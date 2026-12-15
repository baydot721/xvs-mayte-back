import crypto from "node:crypto";
import express, { type NextFunction, type Request, type Response } from "express";
import cors from "cors";
import cookieParser from "cookie-parser";
import { z } from "zod";
import "dotenv/config";
import {
  clearAdminCookie,
  getAuthUserFromRequest,
  getClientIp,
  getUserAgent,
  loginRateLimit,
  requireAuth,
  requireOwner,
  resetLoginRateLimit,
  setAdminCookie,
  signAuthToken,
} from "./auth.js";
import {
  db,
  ensureSchema,
  getAllGuestsForAdmin,
  getConfirmationByGuestId,
  getGuestById,
  getGuestByToken,
  getSetting,
  setSetting,
  type AdminGuest,
} from "./db.js";
import {
  countActiveOwners,
  createUser,
  deleteUser,
  ensureBootstrapOwner,
  getUserById,
  getUserByUsuario,
  listUsers,
  toSafeUser,
  updateUser,
  verifyPassword,
} from "./users.js";
import { getActivity, recordEvent, type EventType } from "./events.js";
import { notifyRsvpChange, notifySummary } from "./email.js";
import {
  getSheetConfig,
  saveSheetUrl,
  syncFromConfiguredSheet,
  syncGuestsFromCsv,
} from "./sheets.js";

export const app = express();

app.set("trust proxy", 1);
app.disable("x-powered-by");
app.use(express.json({ limit: "16kb" }));
app.use(cookieParser());

const explicitOrigins = (process.env.CORS_ORIGINS ?? "")
  .split(",")
  .map((s) => s.trim())
  .filter(Boolean);
const isProduction = process.env.NODE_ENV === "production";

function isOriginAllowed(origin: string | undefined): boolean {
  if (!origin) return true;
  if (explicitOrigins.includes("*") || explicitOrigins.includes(origin)) return true;
  if (isProduction) return false;
  return /^https?:\/\/(localhost|127\.0\.0\.1|192\.168\.\d{1,3}\.\d{1,3}|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3})(:\d+)?$/.test(
    origin,
  );
}

app.use(
  cors({
    origin(origin, callback) {
      callback(null, isOriginAllowed(origin));
    },
    credentials: true,
  }),
);

app.use((req, res, next) => {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Cache-Control", "no-store");
  if (req.path.startsWith("/api")) {
    res.setHeader("Pragma", "no-cache");
  }
  next();
});

let initPromise: Promise<void> | null = null;
app.use(async (_req, _res, next) => {
  try {
    if (!initPromise) {
      initPromise = (async () => {
        await ensureSchema();
        await ensureBootstrapOwner();
      })().catch((error) => {
        initPromise = null;
        throw error;
      });
    }
    await initPromise;
    next();
  } catch (error) {
    next(error);
  }
});

// ---------- Utilidades ----------
const nombreSchema = z
  .string()
  .trim()
  .min(1, "El nombre es obligatorio")
  .max(100, "El nombre es demasiado largo (máx. 100 caracteres)")
  .transform((s) => s.replace(/\s+/g, " "));

const pasesSchema = z.coerce
  .number()
  .int("Los pases deben ser un número entero")
  .min(1, "Debe haber al menos 1 pase")
  .max(20, "El máximo de pases es 20");

const createGuestSchema = z.object({
  nombre: nombreSchema,
  pases: pasesSchema.default(1),
});

const updateGuestSchema = z
  .object({
    nombre: nombreSchema.optional(),
    pases: pasesSchema.optional(),
    activo: z.boolean().optional(),
  })
  .refine((data) => Object.keys(data).length > 0, {
    message: "No hay cambios para guardar",
  });

const loginSchema = z.object({
  usuario: z.string().trim().min(1).max(80),
  password: z.string().min(1).max(200),
});

const rsvpSchema = z.object({
  token: z.string().trim().min(4).max(100),
  asistentes: z.coerce
    .number()
    .int("El número de asistentes debe ser entero")
    .min(0, "El número de asistentes no puede ser negativo")
    .max(20, "El número de asistentes es demasiado alto"),
  mensaje: z
    .string()
    .trim()
    .max(400, "El mensaje es demasiado largo (máx. 400 caracteres)")
    .optional()
    .transform((v) => (v ? v : null)),
});

const guestEventSchema = z.object({
  tipo: z.enum(["apertura", "clic_mapa", "compartir"]),
  detalle: z
    .string()
    .trim()
    .max(120, "El detalle es demasiado largo")
    .optional()
    .transform((v) => (v ? v : null)),
});

const baseUrlSchema = z.object({
  baseUrl: z.string().trim().max(300).default(""),
});

const createUserSchema = z.object({
  usuario: z
    .string()
    .trim()
    .min(3, "El usuario debe tener al menos 3 caracteres")
    .max(40, "El usuario es demasiado largo")
    .regex(/^[a-zA-Z0-9._-]+$/, "El usuario solo puede tener letras, números, punto, guion y guion bajo"),
  nombre: z.string().trim().min(1, "El nombre es obligatorio").max(80, "Nombre demasiado largo"),
  rol: z.enum(["owner", "familia"]),
  password: z.string().min(6, "La contraseña debe tener al menos 6 caracteres").max(100),
});

const updateUserSchema = z
  .object({
    nombre: z.string().trim().min(1).max(80).optional(),
    rol: z.enum(["owner", "familia"]).optional(),
    activo: z.boolean().optional(),
    password: z.string().min(6, "La contraseña debe tener al menos 6 caracteres").max(100).optional(),
  })
  .refine((data) => Object.keys(data).length > 0, {
    message: "No hay cambios para guardar",
  });

async function generateUniqueToken(): Promise<string> {
  for (let attempt = 0; attempt < 8; attempt += 1) {
    const token = crypto.randomBytes(12).toString("base64url");
    const existing = await db.execute({
      sql: "SELECT 1 FROM invitados WHERE token = ? LIMIT 1",
      args: [token],
    });
    if (existing.rows.length === 0) return token;
  }
  throw new Error("No se pudo generar un token único");
}

async function findAdminGuest(id: string): Promise<AdminGuest | null> {
  const all = await getAllGuestsForAdmin();
  return all.find((g) => g.id === id) ?? null;
}

function csvEscape(value: string | number | null | undefined): string {
  const str = value === null || value === undefined ? "" : String(value);
  if (/[",\n\r]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

function handleZodError(res: Response, error: z.ZodError): void {
  const first = error.issues[0];
  res.status(400).json({
    error: first?.message || "Datos inválidos",
    detalles: error.issues.map((i) => ({ camino: i.path.join("."), mensaje: i.message })),
  });
}

async function effectiveBaseUrl(): Promise<string> {
  return (await getSetting("base_url")) ?? "";
}

// ---------- Salud ----------
app.get("/api/health", (_req, res) => {
  res.json({ ok: true, servicio: "xv-mayte-backend" });
});

// ---------- Autenticación ----------
app.post("/api/auth/login", loginRateLimit, async (req, res, next) => {
  try {
    const parsed = loginSchema.safeParse(req.body);
    if (!parsed.success) {
      handleZodError(res, parsed.error);
      return;
    }
    const { usuario, password } = parsed.data;
    const user = await getUserByUsuario(usuario);
    if (!user || !user.activo || !verifyPassword(password, user.password_hash)) {
      res.status(401).json({ error: "Usuario o contraseña incorrectos" });
      return;
    }
    resetLoginRateLimit(req);
    const token = signAuthToken({
      id: user.id,
      usuario: user.usuario,
      nombre: user.nombre,
      rol: user.rol,
    });
    setAdminCookie(res, token);
    res.json({
      ok: true,
      usuario: user.usuario,
      nombre: user.nombre,
      rol: user.rol,
    });
  } catch (error) {
    next(error);
  }
});

app.post("/api/auth/logout", (_req, res) => {
  clearAdminCookie(res);
  res.json({ ok: true });
});

app.get("/api/auth/me", async (req, res, next) => {
  try {
    const user = await getAuthUserFromRequest(req);
    if (!user) {
      res.status(401).json({ error: "No autorizado" });
      return;
    }
    res.json({ usuario: user.usuario, nombre: user.nombre, rol: user.rol });
  } catch (error) {
    next(error);
  }
});

// ---------- API pública (invitado) ----------
app.get("/api/invitados/:token", async (req, res, next) => {
  try {
    const token = String(req.params.token ?? "").trim();
    if (!token || token.length > 100) {
      res.status(404).json({ error: "Invitación no encontrada" });
      return;
    }
    const guest = await getGuestByToken(token);
    if (!guest || guest.activo !== 1) {
      res.status(404).json({ error: "Invitación no encontrada o inactiva" });
      return;
    }
    const confirmation = await getConfirmationByGuestId(guest.id);
    try {
      await recordEvent({
        invitadoId: guest.id,
        invitadoNombre: guest.nombre,
        tipo: "vista",
        ip: getClientIp(req),
        userAgent: getUserAgent(req),
      });
    } catch (eventError) {
      console.error("No se pudo registrar la vista:", eventError);
    }
    res.json({
      nombre: guest.nombre,
      pases: guest.pases,
      confirmacion: confirmation
        ? {
            asistentes: confirmation.asistentes,
            mensaje: confirmation.mensaje,
            actualizadoEn: confirmation.updated_at,
          }
        : null,
    });
  } catch (error) {
    next(error);
  }
});

app.post("/api/invitados/:token/eventos", async (req, res, next) => {
  try {
    const token = String(req.params.token ?? "").trim();
    if (!token || token.length > 100) {
      res.status(404).json({ error: "Invitación no encontrada" });
      return;
    }
    const parsed = guestEventSchema.safeParse(req.body);
    if (!parsed.success) {
      handleZodError(res, parsed.error);
      return;
    }
    const guest = await getGuestByToken(token);
    if (!guest || guest.activo !== 1) {
      res.status(404).json({ error: "Invitación no encontrada o inactiva" });
      return;
    }
    const result = await recordEvent({
      invitadoId: guest.id,
      invitadoNombre: guest.nombre,
      tipo: parsed.data.tipo as EventType,
      detalle: parsed.data.detalle,
      ip: getClientIp(req),
      userAgent: getUserAgent(req),
    });
    res.json({ ok: true, ...result });
  } catch (error) {
    next(error);
  }
});

app.post("/api/confirmaciones", async (req, res, next) => {
  try {
    const parsed = rsvpSchema.safeParse(req.body);
    if (!parsed.success) {
      handleZodError(res, parsed.error);
      return;
    }
    const { token, asistentes, mensaje } = parsed.data;
    const guest = await getGuestByToken(token);
    if (!guest || guest.activo !== 1) {
      res.status(404).json({ error: "Invitación no encontrada o inactiva" });
      return;
    }
    if (asistentes > guest.pases) {
      res.status(400).json({
        error: `Tu invitación permite hasta ${guest.pases} ${guest.pases === 1 ? "lugar" : "lugares"}.`,
      });
      return;
    }

    const now = new Date().toISOString();
    const existing = await getConfirmationByGuestId(guest.id);
    if (existing) {
      await db.execute({
        sql: "UPDATE confirmaciones SET asistentes = ?, mensaje = ?, updated_at = ? WHERE invitado_id = ?",
        args: [asistentes, mensaje, now, guest.id],
      });
    } else {
      await db.execute({
        sql: "INSERT INTO confirmaciones (id, invitado_id, asistentes, mensaje, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
        args: [crypto.randomUUID(), guest.id, asistentes, mensaje, now, now],
      });
    }

    try {
      const tipo: EventType = existing
        ? asistentes === 0
          ? "rsvp_no_asistira"
          : "rsvp_actualizado"
        : asistentes === 0
          ? "rsvp_no_asistira"
          : "rsvp";
      await recordEvent({
        invitadoId: guest.id,
        invitadoNombre: guest.nombre,
        tipo,
        detalle: `${asistentes} ${asistentes === 1 ? "asistente" : "asistentes"}`,
        ip: getClientIp(req),
        userAgent: getUserAgent(req),
        forceNoDedupe: true,
      });
    } catch (eventError) {
      console.error("No se pudo registrar el evento RSVP:", eventError);
    }

    try {
      await notifyRsvpChange({
        nombre: guest.nombre,
        pases: guest.pases,
        asistentes,
        mensaje,
        actualizadoEn: now,
        esActualizacion: Boolean(existing),
      });
    } catch (emailError) {
      console.error("No se pudo enviar el correo de confirmación:", emailError);
    }

    res.json({
      ok: true,
      confirmacion: { asistentes, mensaje, actualizadoEn: now },
      invitado: { nombre: guest.nombre, pases: guest.pases },
    });
  } catch (error) {
    next(error);
  }
});

// ---------- Enlace base ----------
app.get("/api/admin/link-base", requireAuth, async (_req, res, next) => {
  try {
    res.json({ baseUrl: await effectiveBaseUrl() });
  } catch (error) {
    next(error);
  }
});

app.put("/api/admin/link-base", requireOwner, async (req, res, next) => {
  try {
    const parsed = baseUrlSchema.safeParse(req.body);
    if (!parsed.success) {
      handleZodError(res, parsed.error);
      return;
    }
    let baseUrl = parsed.data.baseUrl.trim().replace(/\/+$/, "");
    if (baseUrl) {
      let url: URL;
      try {
        url = new URL(baseUrl);
      } catch {
        res.status(400).json({ error: "La URL base no es válida" });
        return;
      }
      if (url.protocol !== "https:" && url.protocol !== "http:") {
        res.status(400).json({ error: "La URL base debe iniciar con http:// o https://" });
        return;
      }
    }
    await setSetting("base_url", baseUrl);
    res.json({ ok: true, baseUrl });
  } catch (error) {
    next(error);
  }
});

// ---------- Administración de invitados (owner y familia) ----------
app.get("/api/admin/invitados", requireAuth, async (req, res, next) => {
  try {
    const buscar = String(req.query.buscar ?? "").trim().toLowerCase();
    const estado = String(req.query.estado ?? "").trim();
    const all = await getAllGuestsForAdmin();

    const stats = {
      totalInvitados: all.length,
      pasesTotales: all.reduce((sum, g) => sum + g.pases, 0),
      confirmados: all.filter((g) => g.estado === "confirmado").length,
      personasConfirmadas: all.reduce(
        (sum, g) => sum + (g.confirmacion?.asistentes ?? 0),
        0,
      ),
      pendientes: all.filter((g) => g.estado === "pendiente").length,
      noAsistiran: all.filter((g) => g.estado === "no_asistira").length,
      personasEsperadas: all.reduce(
        (sum, g) => sum + (g.confirmacion?.asistentes ?? 0),
        0,
      ),
    };

    let filtered = all;
    if (buscar) {
      filtered = filtered.filter((g) => g.nombre.toLowerCase().includes(buscar));
    }
    if (estado && ["pendiente", "confirmado", "no_asistira"].includes(estado)) {
      filtered = filtered.filter((g) => g.estado === estado);
    }

    res.json({ invitados: filtered, estadisticas: stats });
  } catch (error) {
    next(error);
  }
});

app.post("/api/admin/invitados", requireAuth, async (req, res, next) => {
  try {
    const parsed = createGuestSchema.safeParse(req.body);
    if (!parsed.success) {
      handleZodError(res, parsed.error);
      return;
    }
    const { nombre, pases } = parsed.data;
    const now = new Date().toISOString();
    const id = crypto.randomUUID();
    const token = await generateUniqueToken();
    await db.execute({
      sql: "INSERT INTO invitados (id, nombre, pases, token, activo, created_at, updated_at) VALUES (?, ?, ?, ?, 1, ?, ?)",
      args: [id, nombre, pases, token, now, now],
    });
    const guest = await findAdminGuest(id);
    res.status(201).json({ ok: true, invitado: guest });
  } catch (error) {
    next(error);
  }
});

app.patch("/api/admin/invitados/:id", requireAuth, async (req, res, next) => {
  try {
    const id = String(req.params.id ?? "");
    const existing = await getGuestById(id);
    if (!existing) {
      res.status(404).json({ error: "Invitado no encontrado" });
      return;
    }
    const parsed = updateGuestSchema.safeParse(req.body);
    if (!parsed.success) {
      handleZodError(res, parsed.error);
      return;
    }
    const data = parsed.data;
    if (typeof data.pases === "number") {
      const confirmation = await getConfirmationByGuestId(id);
      if (confirmation && confirmation.asistentes > data.pases) {
        res.status(409).json({
          error: `No puedes reducir los pases a ${data.pases}: el invitado ya confirmó ${confirmation.asistentes} ${confirmation.asistentes === 1 ? "asistente" : "asistentes"}.`,
        });
        return;
      }
    }
    const nombre = data.nombre ?? existing.nombre;
    const pases = data.pases ?? existing.pases;
    const activo = data.activo === undefined ? existing.activo : data.activo ? 1 : 0;
    const now = new Date().toISOString();
    await db.execute({
      sql: "UPDATE invitados SET nombre = ?, pases = ?, activo = ?, updated_at = ? WHERE id = ?",
      args: [nombre, pases, activo, now, id],
    });
    const guest = await findAdminGuest(id);
    res.json({ ok: true, invitado: guest });
  } catch (error) {
    next(error);
  }
});

app.post("/api/admin/invitados/:id/regenerar-token", requireOwner, async (req, res, next) => {
  try {
    const id = String(req.params.id ?? "");
    const existing = await getGuestById(id);
    if (!existing) {
      res.status(404).json({ error: "Invitado no encontrado" });
      return;
    }
    const token = await generateUniqueToken();
    const now = new Date().toISOString();
    await db.execute({
      sql: "UPDATE invitados SET token = ?, updated_at = ? WHERE id = ?",
      args: [token, now, id],
    });
    const guest = await findAdminGuest(id);
    res.json({ ok: true, invitado: guest });
  } catch (error) {
    next(error);
  }
});

app.delete("/api/admin/invitados/:id", requireAuth, async (req, res, next) => {
  try {
    const id = String(req.params.id ?? "");
    const existing = await getGuestById(id);
    if (!existing) {
      res.status(404).json({ error: "Invitado no encontrado" });
      return;
    }
    await db.execute({ sql: "DELETE FROM confirmaciones WHERE invitado_id = ?", args: [id] });
    await db.execute({ sql: "DELETE FROM invitados WHERE id = ?", args: [id] });
    res.json({ ok: true });
  } catch (error) {
    next(error);
  }
});

// ---------- Solo owner: exportación, importación, correo, actividad, usuarios ----------
app.get("/api/admin/export.csv", requireOwner, async (_req, res, next) => {
  try {
    const all = await getAllGuestsForAdmin();
    const header = ["nombre", "pases", "estado", "asistentes", "mensaje", "confirmado_en", "token"];
    const lines = [header.join(",")];
    for (const g of all) {
      lines.push(
        [
          csvEscape(g.nombre),
          csvEscape(g.pases),
          csvEscape(
            g.estado === "pendiente"
              ? "Pendiente"
              : g.estado === "confirmado"
                ? "Confirmado"
                : "No asistirá",
          ),
          csvEscape(g.confirmacion ? g.confirmacion.asistentes : ""),
          csvEscape(g.confirmacion?.mensaje ?? ""),
          csvEscape(g.confirmacion?.updatedAt ?? ""),
          csvEscape(g.token),
        ].join(","),
      );
    }
    const csv = `\uFEFF${lines.join("\r\n")}\r\n`;
    res.setHeader("Content-Type", "text/csv; charset=utf-8");
    res.setHeader("Content-Disposition", 'attachment; filename="invitados-mayte-xv.csv"');
    res.send(csv);
  } catch (error) {
    next(error);
  }
});

const sheetUrlSchema = z.object({
  url: z.string().max(2000).default(""),
});

const importCsvSchema = z.object({
  csv: z.string().min(1, "El contenido está vacío").max(1_500_000, "El contenido es demasiado grande"),
});

app.get("/api/admin/hoja", requireOwner, async (_req, res, next) => {
  try {
    res.json(await getSheetConfig());
  } catch (error) {
    next(error);
  }
});

app.put("/api/admin/hoja", requireOwner, async (req, res, next) => {
  try {
    const parsed = sheetUrlSchema.safeParse(req.body);
    if (!parsed.success) {
      handleZodError(res, parsed.error);
      return;
    }
    try {
      const config = await saveSheetUrl(parsed.data.url);
      res.json({ ok: true, ...config });
    } catch (error) {
      res.status(400).json({ error: error instanceof Error ? error.message : "URL inválida" });
    }
  } catch (error) {
    next(error);
  }
});

app.post("/api/admin/hoja/sincronizar", requireOwner, async (_req, res, next) => {
  try {
    const resultado = await syncFromConfiguredSheet();
    res.json({ ok: true, resultado });
  } catch (error) {
    const message = error instanceof Error ? error.message : "No se pudo sincronizar la hoja";
    const status = /configura|URL|hoja|pública|HTTP|timeout|vacío|filas/i.test(message) ? 400 : 500;
    res.status(status).json({ error: message });
  }
});

app.post("/api/admin/importar", requireOwner, async (req, res, next) => {
  try {
    const parsed = importCsvSchema.safeParse(req.body);
    if (!parsed.success) {
      handleZodError(res, parsed.error);
      return;
    }
    const resultado = await syncGuestsFromCsv(parsed.data.csv, "Importación CSV / Excel");
    res.json({ ok: true, resultado });
  } catch (error) {
    const message = error instanceof Error ? error.message : "No se pudo importar el archivo";
    res.status(400).json({ error: message });
  }
});

app.post("/api/admin/enviar-resumen", requireOwner, async (_req, res, next) => {
  try {
    const result = await notifySummary();
    res.json({
      ok: true,
      enviado: !result.skipped,
      proveedor: result.provider,
      mensaje: result.skipped
        ? "No hay proveedor de correo configurado; el resumen se escribió en la consola del servidor."
        : "Resumen enviado por correo.",
    });
  } catch (error) {
    console.error("Error enviando resumen:", error);
    next(error);
  }
});

app.post("/api/cron/sincronizar-hoja", async (req, res, next) => {
  try {
    const secret = process.env.CRON_SECRET?.trim();
    const auth = req.headers.authorization || "";
    const provided =
      (auth.startsWith("Bearer ") ? auth.slice(7).trim() : "") ||
      String(req.query.secret ?? "").trim();
    if (!secret || provided !== secret) {
      res.status(401).json({ error: "No autorizado" });
      return;
    }
    const resultado = await syncFromConfiguredSheet();
    res.json({ ok: true, resultado });
  } catch (error) {
    next(error);
  }
});

// ---------- Actividad / bitácora (solo owner) ----------
app.get("/api/admin/actividad", requireOwner, async (req, res, next) => {
  try {
    const invitadoId = String(req.query.invitadoId ?? "").trim() || undefined;
    const tipo = String(req.query.tipo ?? "").trim() || undefined;
    const buscar = String(req.query.buscar ?? "").trim() || undefined;
    const desde = String(req.query.desde ?? "").trim() || undefined;
    const hasta = String(req.query.hasta ?? "").trim() || undefined;
    const limiteRaw = Number.parseInt(String(req.query.limite ?? "300"), 10);
    const limite = Number.isFinite(limiteRaw) ? limiteRaw : 300;
    const data = await getActivity({ invitadoId, tipo, buscar, desde, hasta, limite });
    res.json(data);
  } catch (error) {
    next(error);
  }
});

// ---------- Usuarios y roles (solo owner) ----------
app.get("/api/admin/usuarios", requireOwner, async (_req, res, next) => {
  try {
    res.json({ usuarios: await listUsers() });
  } catch (error) {
    next(error);
  }
});

app.post("/api/admin/usuarios", requireOwner, async (req, res, next) => {
  try {
    const parsed = createUserSchema.safeParse(req.body);
    if (!parsed.success) {
      handleZodError(res, parsed.error);
      return;
    }
    const existing = await getUserByUsuario(parsed.data.usuario);
    if (existing) {
      res.status(409).json({ error: "Ese nombre de usuario ya existe" });
      return;
    }
    const user = await createUser(parsed.data);
    res.status(201).json({ ok: true, usuario: user });
  } catch (error) {
    next(error);
  }
});

app.patch("/api/admin/usuarios/:id", requireOwner, async (req, res, next) => {
  try {
    const id = String(req.params.id ?? "");
    const existing = await getUserById(id);
    if (!existing) {
      res.status(404).json({ error: "Usuario no encontrado" });
      return;
    }
    const parsed = updateUserSchema.safeParse(req.body);
    if (!parsed.success) {
      handleZodError(res, parsed.error);
      return;
    }
    const data = parsed.data;
    const willBeOwner = (data.rol ?? existing.rol) === "owner";
    const willBeActive = data.activo === undefined ? existing.activo : data.activo;
    if (existing.rol === "owner" && existing.activo && (!willBeOwner || !willBeActive)) {
      const owners = await countActiveOwners();
      if (owners <= 1) {
        res.status(400).json({ error: "Debe quedar al menos un usuario owner activo." });
        return;
      }
    }
    const updated = await updateUser(id, data);
    res.json({ ok: true, usuario: updated ? toSafeUser(updated as never) : null });
  } catch (error) {
    next(error);
  }
});

app.delete("/api/admin/usuarios/:id", requireOwner, async (req, res, next) => {
  try {
    const id = String(req.params.id ?? "");
    const existing = await getUserById(id);
    if (!existing) {
      res.status(404).json({ error: "Usuario no encontrado" });
      return;
    }
    if (req.adminUser?.id === id) {
      res.status(400).json({ error: "No puedes eliminar tu propio usuario." });
      return;
    }
    if (existing.rol === "owner") {
      const owners = await countActiveOwners();
      if (owners <= 1) {
        res.status(400).json({ error: "Debe quedar al menos un usuario owner activo." });
        return;
      }
    }
    await deleteUser(id);
    res.json({ ok: true });
  } catch (error) {
    next(error);
  }
});

// ---------- 404 y manejo de errores ----------
app.use("/api", (_req, res) => {
  res.status(404).json({ error: "Ruta no encontrada" });
});

app.use((error: unknown, _req: Request, res: Response, _next: NextFunction) => {
  console.error("API error:", error);
  if (res.headersSent) return;
  res.status(500).json({ error: "Error interno del servidor" });
});
