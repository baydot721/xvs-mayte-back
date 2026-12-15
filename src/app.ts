import crypto from "node:crypto";
import express, { type NextFunction, type Request, type Response } from "express";
import cors from "cors";
import cookieParser from "cookie-parser";
import { z } from "zod";
import "dotenv/config";
import {
  clearAdminCookie,
  getAdminUserFromRequest,
  loginRateLimit,
  requireAdmin,
  resetLoginRateLimit,
  setAdminCookie,
  signAdminToken,
  verifyCredentials,
} from "./auth.js";
import { notifyRsvpChange, notifySummary } from "./email.js";
import { getSheetConfig, saveSheetUrl, syncFromConfiguredSheet, syncGuestsFromCsv } from "./sheets.js";
import {
  db,
  ensureSchema,
  getAllGuestsForAdmin,
  getConfirmationByGuestId,
  getGuestById,
  getGuestByToken,
  type AdminGuest,
} from "./db.js";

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
    // API siempre sin caché
    res.setHeader("Pragma", "no-cache");
  }
  next();
});

// Asegura el esquema en cada arranque (en Vercel también se llama desde api/index)
app.use(async (_req, _res, next) => {
  try {
    await ensureSchema();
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

// ---------- Salud ----------
app.get("/api/health", (_req, res) => {
  res.json({ ok: true, servicio: "xv-mayte-backend" });
});

// ---------- Autenticación admin ----------
app.post("/api/auth/login", loginRateLimit, (req, res) => {
  const parsed = loginSchema.safeParse(req.body);
  if (!parsed.success) {
    handleZodError(res, parsed.error);
    return;
  }
  const { usuario, password } = parsed.data;
  try {
    if (!verifyCredentials(usuario, password)) {
      res.status(401).json({ error: "Usuario o contraseña incorrectos" });
      return;
    }
    resetLoginRateLimit(req);
    const token = signAdminToken();
    setAdminCookie(res, token);
    res.json({ ok: true, usuario });
  } catch (error) {
    console.error("login error", error);
    res.status(500).json({ error: "Error de configuración del servidor" });
  }
});

app.post("/api/auth/logout", (_req, res) => {
  clearAdminCookie(res);
  res.json({ ok: true });
});

app.get("/api/auth/me", (req, res) => {
  const usuario = getAdminUserFromRequest(req);
  if (!usuario) {
    res.status(401).json({ error: "No autorizado" });
    return;
  }
  res.json({ usuario });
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

    // Aviso por correo (no bloquea ni rompe la confirmación si falla)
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

// ---------- Administración (protegido) ----------
app.get("/api/admin/invitados", requireAdmin, async (req, res, next) => {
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

app.post("/api/admin/invitados", requireAdmin, async (req, res, next) => {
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

app.patch("/api/admin/invitados/:id", requireAdmin, async (req, res, next) => {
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
    // El token nunca cambia al editar nombre, pases o activo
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

app.post("/api/admin/invitados/:id/regenerar-token", requireAdmin, async (req, res, next) => {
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

app.delete("/api/admin/invitados/:id", requireAdmin, async (req, res, next) => {
  try {
    const id = String(req.params.id ?? "");
    const existing = await getGuestById(id);
    if (!existing) {
      res.status(404).json({ error: "Invitado no encontrado" });
      return;
    }
    await db.execute({
      sql: "DELETE FROM confirmaciones WHERE invitado_id = ?",
      args: [id],
    });
    await db.execute({
      sql: "DELETE FROM invitados WHERE id = ?",
      args: [id],
    });
    res.json({ ok: true });
  } catch (error) {
    next(error);
  }
});

app.post("/api/admin/enviar-resumen", requireAdmin, async (_req, res, next) => {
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

// ---------- Importación masiva y sincronización con Google Sheets / CSV ----------
const sheetUrlSchema = z.object({
  url: z.string().max(2000).default(""),
});

const importCsvSchema = z.object({
  csv: z.string().min(1, "El contenido está vacío").max(1_500_000, "El contenido es demasiado grande"),
});

app.get("/api/admin/hoja", requireAdmin, async (_req, res, next) => {
  try {
    const config = await getSheetConfig();
    res.json(config);
  } catch (error) {
    next(error);
  }
});

app.put("/api/admin/hoja", requireAdmin, async (req, res, next) => {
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
      res.status(400).json({
        error: error instanceof Error ? error.message : "URL inválida",
      });
    }
  } catch (error) {
    next(error);
  }
});

app.post("/api/admin/hoja/sincronizar", requireAdmin, async (_req, res, next) => {
  try {
    const resultado = await syncFromConfiguredSheet();
    res.json({ ok: true, resultado });
  } catch (error) {
    const message =
      error instanceof Error ? error.message : "No se pudo sincronizar la hoja";
    const status = /configura|URL|hoja|pública|HTTP|timeout|vacío|filas/i.test(message)
      ? 400
      : 500;
    res.status(status).json({ error: message });
  }
});

app.post("/api/admin/importar", requireAdmin, async (req, res, next) => {
  try {
    const parsed = importCsvSchema.safeParse(req.body);
    if (!parsed.success) {
      handleZodError(res, parsed.error);
      return;
    }
    const resultado = await syncGuestsFromCsv(parsed.data.csv, "Importación CSV / Excel");
    res.json({ ok: true, resultado });
  } catch (error) {
    const message =
      error instanceof Error ? error.message : "No se pudo importar el archivo";
    res.status(400).json({ error: message });
  }
});

// Endpoint opcional para Vercel Cron u otro programador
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

app.get("/api/admin/export.csv", requireAdmin, async (_req, res, next) => {
  try {
    const all = await getAllGuestsForAdmin();
    const header = [
      "nombre",
      "pases",
      "estado",
      "asistentes",
      "mensaje",
      "confirmado_en",
      "token",
    ];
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
    res.setHeader(
      "Content-Disposition",
      'attachment; filename="invitados-mayte-xv.csv"',
    );
    res.send(csv);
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
