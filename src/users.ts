import crypto from "node:crypto";
import { db } from "./db.js";

export type Rol = "owner" | "familia";

export interface SafeUser {
  id: string;
  usuario: string;
  nombre: string;
  rol: Rol;
  activo: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface UserWithHash extends SafeUser {
  password_hash: string;
  token_version: number;
}

export function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString("hex");
  const hash = crypto.scryptSync(password, salt, 64).toString("hex");
  return `scrypt$${salt}$${hash}`;
}

export function verifyPassword(password: string, stored: string): boolean {
  try {
    const parts = stored.split("$");
    if (parts.length !== 3 || parts[0] !== "scrypt") return false;
    const [, salt, hashHex] = parts;
    const expected = Buffer.from(hashHex, "hex");
    const actual = crypto.scryptSync(password, salt, 64);
    if (expected.length !== actual.length) return false;
    return crypto.timingSafeEqual(expected, actual);
  } catch {
    return false;
  }
}

function mapUser(row: Record<string, unknown>): UserWithHash {
  return {
    id: String(row.id),
    usuario: String(row.usuario),
    nombre: String(row.nombre),
    rol: String(row.rol) === "owner" ? "owner" : "familia",
    activo: Number(row.activo) === 1,
    createdAt: String(row.created_at),
    updatedAt: String(row.updated_at),
    password_hash: String(row.password_hash),
    token_version: Number(row.token_version ?? 0),
  };
}

export function toSafeUser(user: UserWithHash | SafeUser): SafeUser {
  const u = user as UserWithHash;
  const {
    password_hash: _hash,
    token_version: _tv,
    ...safe
  } = u;
  return safe;
}

export async function listUsers(): Promise<SafeUser[]> {
  const result = await db.execute(
    "SELECT * FROM usuarios ORDER BY CASE rol WHEN 'owner' THEN 0 ELSE 1 END, created_at ASC",
  );
  return result.rows.map((r) => toSafeUser(mapUser(r as Record<string, unknown>)));
}

export async function getUserById(id: string): Promise<UserWithHash | null> {
  const result = await db.execute({
    sql: "SELECT * FROM usuarios WHERE id = ?",
    args: [id],
  });
  if (result.rows.length === 0) return null;
  return mapUser(result.rows[0] as Record<string, unknown>);
}

export async function getUserByUsuario(usuario: string): Promise<UserWithHash | null> {
  const result = await db.execute({
    sql: "SELECT * FROM usuarios WHERE lower(usuario) = lower(?)",
    args: [usuario],
  });
  if (result.rows.length === 0) return null;
  return mapUser(result.rows[0] as Record<string, unknown>);
}

export async function createUser(input: {
  usuario: string;
  nombre: string;
  rol: Rol;
  password: string;
  activo?: boolean;
}): Promise<SafeUser> {
  const now = new Date().toISOString();
  const id = crypto.randomUUID();
  await db.execute({
    sql: "INSERT INTO usuarios (id, usuario, nombre, rol, password_hash, activo, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    args: [
      id,
      input.usuario,
      input.nombre,
      input.rol,
      hashPassword(input.password),
      input.activo === false ? 0 : 1,
      now,
      now,
    ],
  });
  const created = await getUserById(id);
  if (!created) throw new Error("No se pudo crear el usuario");
  return toSafeUser(created);
}

export async function updateUser(
  id: string,
  input: { nombre?: string; rol?: Rol; activo?: boolean; password?: string },
): Promise<SafeUser | null> {
  const existing = await getUserById(id);
  if (!existing) return null;
  const now = new Date().toISOString();
  const nombre = input.nombre ?? existing.nombre;
  const rol = input.rol ?? existing.rol;
  const activo = input.activo === undefined ? existing.activo : input.activo;
  const passwordHash = input.password
    ? hashPassword(input.password)
    : existing.password_hash;
  const invalidateSessions =
    Boolean(input.password) ||
    rol !== existing.rol ||
    (input.activo !== undefined && !input.activo);
  const tokenVersion = invalidateSessions
    ? existing.token_version + 1
    : existing.token_version;
  await db.execute({
    sql: "UPDATE usuarios SET nombre = ?, rol = ?, activo = ?, password_hash = ?, token_version = ?, updated_at = ? WHERE id = ?",
    args: [nombre, rol, activo ? 1 : 0, passwordHash, tokenVersion, now, id],
  });
  const updated = await getUserById(id);
  return updated ? toSafeUser(updated) : null;
}

export async function deleteUser(id: string): Promise<void> {
  await db.execute({ sql: "DELETE FROM usuarios WHERE id = ?", args: [id] });
}

export async function countActiveOwners(): Promise<number> {
  const result = await db.execute(
    "SELECT COUNT(*) AS total FROM usuarios WHERE rol = 'owner' AND activo = 1",
  );
  const row = result.rows[0] as Record<string, unknown> | undefined;
  return Number(row?.total ?? 0);
}

let bootstrapPromise: Promise<void> | null = null;

export function ensureBootstrapOwner(): Promise<void> {
  if (!bootstrapPromise) {
    bootstrapPromise = (async () => {
      const result = await db.execute("SELECT COUNT(*) AS total FROM usuarios");
      const row = result.rows[0] as Record<string, unknown> | undefined;
      const total = Number(row?.total ?? 0);
      if (total > 0) return;
      const usuario = process.env.ADMIN_USER?.trim() || "admin";
      const password = process.env.ADMIN_PASSWORD;
      if (!password) {
        if (process.env.NODE_ENV === "production") {
          throw new Error("Falta configurar ADMIN_PASSWORD para crear el usuario owner inicial");
        }
        throw new Error("Falta configurar ADMIN_PASSWORD en .env");
      }
      await createUser({
        usuario,
        nombre: "Administrador",
        rol: "owner",
        password,
      });
      console.log(`Usuario owner inicial creado: ${usuario}`);
    })().catch((error) => {
      bootstrapPromise = null;
      throw error;
    });
  }
  return bootstrapPromise;
}
