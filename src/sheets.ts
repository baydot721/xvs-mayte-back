import crypto from "node:crypto";
import dns from "node:dns/promises";
import net from "node:net";
import { db, getAllGuestsForAdmin, getSetting, setSetting, type AdminGuest } from "./db.js";

export interface SyncError {
  fila: number;
  mensaje: string;
}

export interface SyncResult {
  totalFilas: number;
  creados: number;
  actualizados: number;
  sinCambios: number;
  errores: SyncError[];
  fecha: string;
  origen: string;
}

export interface SheetConfig {
  url: string;
  urlOriginal: string;
  configurada: boolean;
  ultimaSincronizacion: SyncResult | null;
}

const SHEET_URL_KEY = "hoja_url";
const SHEET_URL_ORIGINAL_KEY = "hoja_url_original";
const LAST_SYNC_KEY = "hoja_ultima_sincronizacion";

function normalizeText(value: string): string {
  return value
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase()
    .replace(/\s+/g, " ")
    .trim();
}

const ALLOWED_SHEET_HOSTS = new Set(["docs.google.com", "docs.googleusercontent.com"]);

function isAllowedSheetHost(hostname: string): boolean {
  return ALLOWED_SHEET_HOSTS.has(hostname.toLowerCase());
}

function isPrivateHostname(hostname: string): boolean {
  const host = hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (
    host === "localhost" ||
    host === "0.0.0.0" ||
    host === "::1" ||
    host.endsWith(".local") ||
    host.endsWith(".internal")
  ) {
    return true;
  }
  if (/^127\./.test(host) || /^10\./.test(host) || /^169\.254\./.test(host)) return true;
  if (/^192\.168\./.test(host)) return true;
  if (/^172\.(1[6-9]|2\d|3[01])\./.test(host)) return true;
  if (/^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./.test(host)) return true;
  return false;
}

export function normalizeSheetUrl(input: string): string {
  const raw = input.trim();
  if (!raw) throw new Error("La URL está vacía");
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new Error("La URL no es válida. Debe comenzar con https://");
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    throw new Error("Solo se permiten enlaces http(s)");
  }
  if (isPrivateHostname(url.hostname)) {
    throw new Error("La URL no puede apuntar a una dirección local o privada");
  }
  if (!isAllowedSheetHost(url.hostname)) {
    throw new Error("Solo se permiten enlaces de Google Sheets (docs.google.com)");
  }

  if (url.hostname.toLowerCase() === "docs.google.com" && url.pathname.includes("/spreadsheets/d/")) {
    // Enlaces gviz ya devuelven CSV; se dejan tal cual
    if (url.pathname.includes("/gviz/")) return url.toString();

    const pubMatch = url.pathname.match(/^\/spreadsheets\/d\/e\/([^/]+)/);
    if (pubMatch) {
      const pub = new URL(`https://docs.google.com/spreadsheets/d/e/${pubMatch[1]}/pub`);
      pub.searchParams.set("output", "csv");
      return pub.toString();
    }

    const match = url.pathname.match(/^\/spreadsheets\/d\/([^/]+)/);
    if (match?.[1]) {
      let gid = url.searchParams.get("gid");
      if (!gid && url.hash) {
        const hashMatch = url.hash.match(/gid=(\d+)/);
        if (hashMatch?.[1]) gid = hashMatch[1];
      }
      const out = new URL(`https://docs.google.com/spreadsheets/d/${match[1]}/export`);
      out.searchParams.set("format", "csv");
      if (gid) out.searchParams.set("gid", gid);
      return out.toString();
    }
  }
  return url.toString();
}

function isPrivateIp(ip: string): boolean {
  if (net.isIPv4(ip)) {
    return (
      /^127\./.test(ip) ||
      /^10\./.test(ip) ||
      /^0\./.test(ip) ||
      /^169\.254\./.test(ip) ||
      /^192\.168\./.test(ip) ||
      /^172\.(1[6-9]|2\d|3[01])\./.test(ip) ||
      /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./.test(ip) ||
      /^(22[4-9]|23\d|24\d|25[0-5])\./.test(ip)
    );
  }
  if (net.isIPv6(ip)) {
    const lower = ip.toLowerCase();
    if (lower === "::1" || lower === "::") return true;
    if (lower.startsWith("fc") || lower.startsWith("fd")) return true; // unique local
    if (/^fe[89ab]/.test(lower)) return true; // link-local
    const v4 = lower.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
    if (v4?.[1]) return isPrivateIp(v4[1]);
    return false;
  }
  return true;
}

async function assertSafeSheetUrl(inputUrl: string): Promise<URL> {
  const normalized = normalizeSheetUrl(inputUrl);
  const url = new URL(normalized);
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    throw new Error("Solo se permiten enlaces http(s)");
  }
  if (isPrivateHostname(url.hostname)) {
    throw new Error("La URL no puede apuntar a una dirección local o privada");
  }
  if (!isAllowedSheetHost(url.hostname)) {
    throw new Error("Solo se permiten enlaces de Google Sheets (docs.google.com)");
  }
  if (net.isIP(url.hostname)) {
    if (isPrivateIp(url.hostname)) {
      throw new Error("La URL no puede apuntar a una dirección local o privada");
    }
    return url;
  }
  let addresses: Array<{ address: string; family: number }>;
  try {
    addresses = await dns.lookup(url.hostname, { all: true, verbatim: true });
  } catch {
    throw new Error("No se pudo resolver el dominio de la hoja");
  }
  if (addresses.length === 0 || addresses.some((a) => isPrivateIp(a.address))) {
    throw new Error("La URL no puede apuntar a una dirección local o privada");
  }
  return url;
}

export async function fetchSheetText(inputUrl: string): Promise<string> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 15_000);
  let response: Response | null = null;
  try {
    let currentUrl = inputUrl;
    for (let hop = 0; hop < 4; hop += 1) {
      const url = await assertSafeSheetUrl(currentUrl);
      response = await fetch(url, {
        method: "GET",
        redirect: "manual",
        signal: controller.signal,
        headers: {
          Accept: "text/csv,text/plain;q=0.9,*/*;q=0.5",
          "User-Agent": "XV-Mayte-Invitaciones/1.0",
        },
      });
      if (response.status >= 300 && response.status < 400) {
        const location = response.headers.get("location");
        if (!location) break;
        if (hop === 3) throw new Error("Demasiadas redirecciones al descargar la hoja");
        const next = new URL(location, url);
        if (next.protocol !== "https:" && next.protocol !== "http:") {
          throw new Error("Redirección no permitida");
        }
        currentUrl = next.toString();
        continue;
      }
      break;
    }
  } catch (error) {
    clearTimeout(timeout);
    if (error instanceof Error && error.name === "AbortError") {
      throw new Error("La hoja tardó demasiado en responder (timeout)");
    }
    if (
      error instanceof Error &&
      /privada|resolver|redirección|permiten|inválida|vacía|Google Sheets/i.test(error.message)
    ) {
      throw error;
    }
    throw new Error("No se pudo descargar la hoja. Revisa que el enlace sea público y válido.");
  }
  clearTimeout(timeout);
  if (!response) throw new Error("No se pudo descargar la hoja");
  if (!response.ok) {
    throw new Error(
      `No se pudo descargar la hoja (HTTP ${response.status}). Verifica que esté compartida como “Cualquiera con el enlace puede ver”.`,
    );
  }
  const contentType = (response.headers.get("content-type") || "").toLowerCase();
  const buffer = await response.arrayBuffer();
  if (buffer.byteLength > 2_000_000) {
    throw new Error("La hoja es demasiado grande (máximo 2 MB)");
  }
  const text = new TextDecoder("utf-8").decode(buffer).replace(/^\uFEFF/, "");
  if (contentType.includes("text/html") || /^\s*<(!doctype|html)/i.test(text)) {
    throw new Error(
      "El enlace devolvió una página HTML en lugar de CSV. Comparte la hoja como “Cualquiera con el enlace puede ver” o publica la hoja y usa ese enlace.",
    );
  }
  return text;
}

export function parseDelimited(text: string): string[][] {
  const clean = text.replace(/^\uFEFF/, "").replace(/\r\n?/g, "\n");
  const firstLine = clean.split("\n").find((line) => line.trim().length > 0) ?? "";
  const countChar = (ch: string) => {
    let count = 0;
    let inQuotes = false;
    for (let i = 0; i < firstLine.length; i += 1) {
      const c = firstLine[i];
      if (c === '"') {
        if (inQuotes && firstLine[i + 1] === '"') i += 1;
        else inQuotes = !inQuotes;
      } else if (c === ch && !inQuotes) count += 1;
    }
    return count;
  };
  const comma = countChar(",");
  const semicolon = countChar(";");
  const tab = countChar("\t");
  const delimiter = tab >= comma && tab >= semicolon ? "\t" : semicolon > comma ? ";" : ",";

  const rows: string[][] = [];
  let row: string[] = [];
  let field = "";
  let inQuotes = false;
  for (let i = 0; i < clean.length; i += 1) {
    const char = clean[i];
    if (inQuotes) {
      if (char === '"') {
        if (clean[i + 1] === '"') {
          field += '"';
          i += 1;
        } else {
          inQuotes = false;
        }
      } else {
        field += char;
      }
    } else if (char === '"') {
      inQuotes = true;
    } else if (char === delimiter) {
      row.push(field);
      field = "";
    } else if (char === "\n") {
      row.push(field);
      rows.push(row);
      row = [];
      field = "";
    } else {
      field += char;
    }
  }
  row.push(field);
  rows.push(row);
  return rows;
}

type ColumnMap = {
  nombre: number;
  pases: number | null;
  token: number | null;
  activo: number | null;
};

function detectColumns(headerRow: string[]): ColumnMap | null {
  const normalized = headerRow.map((c) => normalizeText(c));
  const find = (aliases: string[]): number | null => {
    for (const alias of aliases) {
      const idx = normalized.indexOf(alias);
      if (idx !== -1) return idx;
    }
    return null;
  };
  const nombre = find([
    "nombre",
    "nombres",
    "invitado",
    "invitada",
    "familia",
    "name",
    "nombre completo",
    "nombre del invitado",
    "nombre de la familia",
  ]);
  if (nombre === null) return null;
  const pases = find([
    "pases",
    "lugares",
    "invitados",
    "numero de invitados",
    "num de invitados",
    "nro de invitados",
    "cantidad de invitados",
    "cantidad",
    "max_invitados",
    "max invitados",
    "maximo",
    "cupo",
    "personas",
    "asistentes",
    "pax",
  ]);
  const token = find(["token", "enlace", "link"]);
  const activo = find(["activo", "estado", "habilitado"]);
  return { nombre, pases, token, activo };
}

function parsePases(raw: string | undefined): number | null {
  if (raw === undefined || raw === null || raw.trim() === "") return 1;
  const match = raw.match(/\d+/);
  if (!match) return null;
  const value = Number.parseInt(match[0], 10);
  if (!Number.isFinite(value) || value < 1 || value > 20) return null;
  return value;
}

function parseActivo(raw: string | undefined): boolean | null {
  if (raw === undefined || raw === null || raw.trim() === "") return null;
  const v = normalizeText(raw);
  if (["no", "0", "false", "inactivo", "inactiva", "desactivado"].includes(v)) return false;
  if (["si", "1", "true", "activo", "activa", "habilitado"].includes(v)) return true;
  return null;
}

async function generateUniqueToken(usedTokens: Set<string>): Promise<string> {
  for (let attempt = 0; attempt < 10; attempt += 1) {
    const token = crypto.randomBytes(12).toString("base64url");
    if (usedTokens.has(token)) continue;
    const existing = await db.execute({
      sql: "SELECT 1 FROM invitados WHERE token = ? LIMIT 1",
      args: [token],
    });
    if (existing.rows.length === 0) return token;
  }
  throw new Error("No se pudo generar un token único");
}

export async function syncGuestsFromCsv(
  csvText: string,
  origen = "Importación CSV",
): Promise<SyncResult> {
  const rows = parseDelimited(csvText).filter((r) => r.some((c) => c.trim() !== ""));
  if (rows.length === 0) throw new Error("El archivo está vacío o no contiene filas");

  let columns: ColumnMap | null = null;
  let dataStart = 1;
  const headerSearchLimit = Math.min(rows.length, 6);
  for (let i = 0; i < headerSearchLimit; i += 1) {
    const detected = detectColumns(rows[i]);
    if (detected) {
      columns = detected;
      dataStart = i + 1;
      break;
    }
  }
  if (!columns) {
    // Sin encabezados: columna 1 = nombre, columna 2 = pases, columna 3 = token (opcional)
    columns = { nombre: 0, pases: 1, token: 2, activo: null };
    dataStart = 0;
  }
  const dataRows = rows.slice(dataStart);
  if (dataRows.length === 0) throw new Error("No hay filas de invitados después del encabezado");
  if (dataRows.length > 3000) throw new Error("Demasiadas filas (máximo 3000 por sincronización)");

  const existing = await getAllGuestsForAdmin();
  const byToken = new Map(existing.map((g) => [g.token, g]));
  const byName = new Map(existing.map((g) => [normalizeText(g.nombre), g]));
  const usedTokens = new Set(existing.map((g) => g.token));
  const seenNames = new Set<string>();
  const seenTokens = new Set<string>();

  const result: SyncResult = {
    totalFilas: dataRows.length,
    creados: 0,
    actualizados: 0,
    sinCambios: 0,
    errores: [],
    fecha: new Date().toISOString(),
    origen,
  };

  const addError = (fila: number, mensaje: string) => {
    if (result.errores.length < 80) result.errores.push({ fila, mensaje });
  };

  for (let i = 0; i < dataRows.length; i += 1) {
    const row = dataRows[i];
    const fila = dataStart + i + 1; // número de fila en la hoja (1-based)
    const nombreRaw = (row[columns.nombre] ?? "").trim().replace(/\s+/g, " ");
    if (!nombreRaw) {
      addError(fila, "Falta el nombre");
      continue;
    }
    if (nombreRaw.length > 100) {
      addError(fila, "El nombre es demasiado largo (máx. 100 caracteres)");
      continue;
    }
    const pasesRaw = columns.pases !== null ? row[columns.pases] : undefined;
    const pases = parsePases(pasesRaw);
    if (pases === null) {
      addError(fila, `Pases inválidos “${String(pasesRaw ?? "").trim()}” (debe ser un entero del 1 al 20)`);
      continue;
    }
    const tokenRaw = columns.token !== null ? (row[columns.token] ?? "").trim() : "";
    const activoRaw = columns.activo !== null ? parseActivo(row[columns.activo]) : null;

    const normName = normalizeText(nombreRaw);
    if (seenNames.has(normName)) {
      addError(fila, `Nombre duplicado en la hoja: “${nombreRaw}”`);
      continue;
    }
    seenNames.add(normName);

    let target: AdminGuest | undefined;
    if (tokenRaw && byToken.has(tokenRaw) && !seenTokens.has(tokenRaw)) {
      target = byToken.get(tokenRaw);
    }
    if (!target) {
      target = byName.get(normName);
    }
    if (tokenRaw && target && target.token !== tokenRaw && byToken.has(tokenRaw)) {
      addError(fila, `El token “${tokenRaw}” ya pertenece a otro invitado`);
      continue;
    }
    if (target) seenTokens.add(target.token);

    const now = new Date().toISOString();
    if (target) {
      const newNombre = nombreRaw;
      const newPases = pases;
      const newActivo = activoRaw === null ? target.activo : activoRaw;
      if (target.confirmacion && target.confirmacion.asistentes > newPases) {
        addError(
          fila,
          `No se actualizó “${newNombre}”: ya confirmó ${target.confirmacion.asistentes} asistentes y la hoja indica ${newPases} pases`,
        );
        continue;
      }
      const changed =
        target.nombre !== newNombre ||
        target.pases !== newPases ||
        target.activo !== newActivo;
      if (changed) {
        await db.execute({
          sql: "UPDATE invitados SET nombre = ?, pases = ?, activo = ?, updated_at = ? WHERE id = ?",
          args: [newNombre, newPases, newActivo ? 1 : 0, now, target.id],
        });
        // mantener mapas actualizados por si hay filas posteriores
        byName.delete(normalizeText(target.nombre));
        const updated: AdminGuest = {
          ...target,
          nombre: newNombre,
          pases: newPases,
          activo: newActivo,
          updatedAt: now,
        };
        byName.set(normName, updated);
        byToken.set(updated.token, updated);
        result.actualizados += 1;
      } else {
        result.sinCambios += 1;
      }
      continue;
    }

    // Nuevo invitado: siempre se genera un token seguro
    const token = await generateUniqueToken(usedTokens);
    usedTokens.add(token);
    const id = crypto.randomUUID();
    await db.execute({
      sql: "INSERT INTO invitados (id, nombre, pases, token, activo, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
      args: [id, nombreRaw, pases, token, activoRaw === false ? 0 : 1, now, now],
    });
    const created = {
      id,
      nombre: nombreRaw,
      pases,
      token,
      activo: activoRaw === false ? false : true,
      createdAt: now,
      updatedAt: now,
      confirmacion: null,
      estado: "pendiente" as const,
    };
    byName.set(normName, created);
    byToken.set(token, created);
    seenTokens.add(token);
    result.creados += 1;
  }

  return result;
}

export async function getSheetConfig(): Promise<SheetConfig> {
  const url = (await getSetting(SHEET_URL_KEY)) || process.env.INVITADOS_SHEET_URL?.trim() || "";
  const urlOriginal = (await getSetting(SHEET_URL_ORIGINAL_KEY)) || url;
  const lastRaw = await getSetting(LAST_SYNC_KEY);
  let ultimaSincronizacion: SyncResult | null = null;
  if (lastRaw) {
    try {
      ultimaSincronizacion = JSON.parse(lastRaw) as SyncResult;
    } catch {
      ultimaSincronizacion = null;
    }
  }
  return { url, urlOriginal, configurada: Boolean(url), ultimaSincronizacion };
}

export async function saveSheetUrl(input: string): Promise<SheetConfig> {
  const raw = input.trim();
  if (!raw) {
    await setSetting(SHEET_URL_KEY, "");
    await setSetting(SHEET_URL_ORIGINAL_KEY, "");
    return getSheetConfig();
  }
  const normalized = normalizeSheetUrl(raw);
  await setSetting(SHEET_URL_KEY, normalized);
  await setSetting(SHEET_URL_ORIGINAL_KEY, raw);
  return getSheetConfig();
}

export async function syncFromConfiguredSheet(): Promise<SyncResult> {
  const config = await getSheetConfig();
  if (!config.url) {
    throw new Error("Primero configura el enlace público de tu hoja de cálculo");
  }
  const csv = await fetchSheetText(config.url);
  const result = await syncGuestsFromCsv(csv, "Google Sheets / hoja pública");
  await setSetting(LAST_SYNC_KEY, JSON.stringify(result));
  return result;
}
