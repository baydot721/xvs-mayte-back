import { createClient, type Client } from "@libsql/client";
import fs from "node:fs";
import path from "node:path";
import "dotenv/config";

const rawUrl = process.env.DATABASE_URL?.trim() || "file:./data/invitados.db";
const authToken = process.env.DATABASE_AUTH_TOKEN?.trim() || undefined;

if (rawUrl.startsWith("file:")) {
  const filePath = rawUrl.slice("file:".length);
  const dir = path.dirname(path.resolve(filePath));
  fs.mkdirSync(dir, { recursive: true });
}

export const db: Client = createClient({ url: rawUrl, authToken });

let schemaPromise: Promise<void> | null = null;

export function ensureSchema(): Promise<void> {
  if (!schemaPromise) {
    schemaPromise = (async () => {
      await db.execute(`
        CREATE TABLE IF NOT EXISTS invitados (
          id TEXT PRIMARY KEY,
          nombre TEXT NOT NULL,
          pases INTEGER NOT NULL CHECK (pases >= 1),
          token TEXT NOT NULL UNIQUE,
          activo INTEGER NOT NULL DEFAULT 1,
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL
        )
      `);
      await db.execute(`
        CREATE TABLE IF NOT EXISTS confirmaciones (
          id TEXT PRIMARY KEY,
          invitado_id TEXT NOT NULL UNIQUE REFERENCES invitados(id) ON DELETE CASCADE,
          asistentes INTEGER NOT NULL CHECK (asistentes >= 0),
          mensaje TEXT,
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL
        )
      `);
      await db.execute(
        `CREATE INDEX IF NOT EXISTS idx_confirmaciones_invitado ON confirmaciones(invitado_id)`,
      );
      await db.execute(`
        CREATE TABLE IF NOT EXISTS ajustes (
          clave TEXT PRIMARY KEY,
          valor TEXT NOT NULL,
          updated_at TEXT NOT NULL
        )
      `);
      await db.execute(`
        CREATE TABLE IF NOT EXISTS usuarios (
          id TEXT PRIMARY KEY,
          usuario TEXT NOT NULL UNIQUE,
          nombre TEXT NOT NULL,
          rol TEXT NOT NULL CHECK (rol IN ('owner', 'familia')),
          password_hash TEXT NOT NULL,
          activo INTEGER NOT NULL DEFAULT 1,
          token_version INTEGER NOT NULL DEFAULT 0,
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL
        )
      `);
      await db.execute(`
        CREATE TABLE IF NOT EXISTS eventos (
          id TEXT PRIMARY KEY,
          invitado_id TEXT,
          invitado_nombre TEXT NOT NULL,
          tipo TEXT NOT NULL,
          detalle TEXT,
          ip TEXT,
          user_agent TEXT,
          created_at TEXT NOT NULL
        )
      `);
      // Migración para bases existentes creadas antes de token_version
      try {
        await db.execute("ALTER TABLE usuarios ADD COLUMN token_version INTEGER NOT NULL DEFAULT 0");
      } catch {
        /* la columna ya existe */
      }
      await db.execute(
        `CREATE INDEX IF NOT EXISTS idx_eventos_invitado ON eventos(invitado_id)`,
      );
      await db.execute(
        `CREATE INDEX IF NOT EXISTS idx_eventos_created ON eventos(created_at)`,
      );
      await db.execute(
        `CREATE INDEX IF NOT EXISTS idx_eventos_tipo ON eventos(tipo)`,
      );
    })().catch((error) => {
      schemaPromise = null;
      throw error;
    });
  }
  return schemaPromise;
}

export interface InvitadoRow {
  id: string;
  nombre: string;
  pases: number;
  token: string;
  activo: number;
  created_at: string;
  updated_at: string;
}

export interface ConfirmacionRow {
  id: string;
  invitado_id: string;
  asistentes: number;
  mensaje: string | null;
  created_at: string;
  updated_at: string;
}

export type AdminGuest = {
  id: string;
  nombre: string;
  pases: number;
  token: string;
  activo: boolean;
  createdAt: string;
  updatedAt: string;
  confirmacion: {
    asistentes: number;
    mensaje: string | null;
    createdAt: string;
    updatedAt: string;
  } | null;
  estado: "pendiente" | "confirmado" | "no_asistira";
};

export function mapGuestRow(row: Record<string, unknown>): InvitadoRow {
  return {
    id: String(row.id),
    nombre: String(row.nombre),
    pases: Number(row.pases),
    token: String(row.token),
    activo: Number(row.activo),
    created_at: String(row.created_at),
    updated_at: String(row.updated_at),
  };
}

export async function getAllGuestsForAdmin(): Promise<AdminGuest[]> {
  const result = await db.execute(`
    SELECT
      i.id, i.nombre, i.pases, i.token, i.activo, i.created_at, i.updated_at,
      c.asistentes, c.mensaje, c.created_at AS conf_created_at, c.updated_at AS conf_updated_at
    FROM invitados i
    LEFT JOIN confirmaciones c ON c.invitado_id = i.id
    ORDER BY i.created_at DESC
  `);

  return result.rows.map((row) => {
    const r = row as Record<string, unknown>;
    const hasConfirmation =
      r.asistentes !== null && r.asistentes !== undefined;
    const asistentes = hasConfirmation ? Number(r.asistentes) : null;
    const confirmacion =
      hasConfirmation && asistentes !== null
        ? {
            asistentes,
            mensaje: r.mensaje === null || r.mensaje === undefined ? null : String(r.mensaje),
            createdAt: String(r.conf_created_at ?? ""),
            updatedAt: String(r.conf_updated_at ?? ""),
          }
        : null;
    const estado: AdminGuest["estado"] = !confirmacion
      ? "pendiente"
      : confirmacion.asistentes > 0
        ? "confirmado"
        : "no_asistira";
    return {
      id: String(r.id),
      nombre: String(r.nombre),
      pases: Number(r.pases),
      token: String(r.token),
      activo: Number(r.activo) === 1,
      createdAt: String(r.created_at),
      updatedAt: String(r.updated_at),
      confirmacion,
      estado,
    };
  });
}

export async function getGuestById(id: string): Promise<InvitadoRow | null> {
  const result = await db.execute({
    sql: "SELECT * FROM invitados WHERE id = ?",
    args: [id],
  });
  if (result.rows.length === 0) return null;
  return mapGuestRow(result.rows[0] as Record<string, unknown>);
}

export async function getGuestByToken(token: string): Promise<InvitadoRow | null> {
  const result = await db.execute({
    sql: "SELECT * FROM invitados WHERE token = ?",
    args: [token],
  });
  if (result.rows.length === 0) return null;
  return mapGuestRow(result.rows[0] as Record<string, unknown>);
}

export async function getConfirmationByGuestId(
  invitadoId: string,
): Promise<ConfirmacionRow | null> {
  const result = await db.execute({
    sql: "SELECT * FROM confirmaciones WHERE invitado_id = ?",
    args: [invitadoId],
  });
  if (result.rows.length === 0) return null;
  const r = result.rows[0] as Record<string, unknown>;
  return {
    id: String(r.id),
    invitado_id: String(r.invitado_id),
    asistentes: Number(r.asistentes),
    mensaje: r.mensaje === null || r.mensaje === undefined ? null : String(r.mensaje),
    created_at: String(r.created_at),
    updated_at: String(r.updated_at),
  };
}

export async function getSetting(clave: string): Promise<string | null> {
  const result = await db.execute({
    sql: "SELECT valor FROM ajustes WHERE clave = ?",
    args: [clave],
  });
  if (result.rows.length === 0) return null;
  const row = result.rows[0] as Record<string, unknown>;
  return row.valor === null || row.valor === undefined ? null : String(row.valor);
}

export async function setSetting(clave: string, valor: string): Promise<void> {
  await db.execute({
    sql: `INSERT INTO ajustes (clave, valor, updated_at) VALUES (?, ?, ?)
          ON CONFLICT(clave) DO UPDATE SET valor = excluded.valor, updated_at = excluded.updated_at`,
    args: [clave, valor, new Date().toISOString()],
  });
}
