import type { NextFunction, Request, Response } from "express";
import jwt from "jsonwebtoken";
import { getUserById, type Rol } from "./users.js";

export const COOKIE_NAME = "xv_admin";
const TOKEN_TTL = "7d";

export interface AuthUser {
  id: string;
  usuario: string;
  nombre: string;
  rol: Rol;
}

declare global {
  // eslint-disable-next-line @typescript-eslint/no-namespace
  namespace Express {
    interface Request {
      adminUser?: AuthUser;
    }
  }
}

function getSecret(): string {
  const secret = process.env.JWT_SECRET?.trim();
  if (!secret) {
    if (process.env.NODE_ENV === "production") {
      throw new Error("Falta configurar JWT_SECRET en producción");
    }
    return "dev-only-secret-change-me";
  }
  return secret;
}

export function signAuthToken(user: AuthUser & { tokenVersion: number }): string {
  return jwt.sign(
    {
      sub: user.id,
      usuario: user.usuario,
      nombre: user.nombre,
      rol: user.rol,
      tv: user.tokenVersion,
    },
    getSecret(),
    { expiresIn: TOKEN_TTL, algorithm: "HS256" },
  );
}

export function setAdminCookie(res: Response, token: string): void {
  const isProd = process.env.NODE_ENV === "production";
  res.cookie(COOKIE_NAME, token, {
    httpOnly: true,
    sameSite: "lax",
    secure: isProd,
    path: "/",
    maxAge: 7 * 24 * 60 * 60 * 1000,
  });
}

export function clearAdminCookie(res: Response): void {
  const isProd = process.env.NODE_ENV === "production";
  res.clearCookie(COOKIE_NAME, {
    httpOnly: true,
    sameSite: "lax",
    secure: isProd,
    path: "/",
  });
}

function extractToken(req: Request): string | null {
  const authHeader = req.headers.authorization;
  if (authHeader && authHeader.startsWith("Bearer ")) {
    const token = authHeader.slice("Bearer ".length).trim();
    if (token) return token;
  }
  const cookies = (req as Request & { cookies?: Record<string, string> }).cookies;
  return cookies?.[COOKIE_NAME] ?? null;
}

export async function getAuthUserFromRequest(req: Request): Promise<AuthUser | null> {
  const token = extractToken(req);
  if (!token) return null;
  let payload: jwt.JwtPayload | string;
  try {
    payload = jwt.verify(token, getSecret(), { algorithms: ["HS256"] });
  } catch {
    return null;
  }
  if (typeof payload === "string" || typeof payload.sub !== "string") return null;
  const user = await getUserById(payload.sub);
  if (!user || !user.activo) return null;
  if (typeof payload.tv !== "number" || payload.tv !== user.token_version) return null;
  return { id: user.id, usuario: user.usuario, nombre: user.nombre, rol: user.rol };
}

export async function requireAuth(
  req: Request,
  res: Response,
  next: NextFunction,
): Promise<void> {
  try {
    const user = await getAuthUserFromRequest(req);
    if (!user) {
      res.status(401).json({ error: "No autorizado. Inicia sesión nuevamente." });
      return;
    }
    req.adminUser = user;
    next();
  } catch (error) {
    next(error);
  }
}

export async function requireOwner(
  req: Request,
  res: Response,
  next: NextFunction,
): Promise<void> {
  try {
    const user = await getAuthUserFromRequest(req);
    if (!user) {
      res.status(401).json({ error: "No autorizado. Inicia sesión nuevamente." });
      return;
    }
    if (user.rol !== "owner") {
      res.status(403).json({ error: "No tienes permiso para realizar esta acción." });
      return;
    }
    req.adminUser = user;
    next();
  } catch (error) {
    next(error);
  }
}

export function getClientIp(req: Request): string {
  return req.ip || "desconocida";
}

export function getUserAgent(req: Request): string {
  return String(req.headers["user-agent"] ?? "").slice(0, 300);
}

// Límite simple en memoria para intentos de login
const loginAttempts = new Map<string, { count: number; resetAt: number }>();

export function resetLoginRateLimit(req: Request): void {
  loginAttempts.delete(getClientIp(req));
}

export function loginRateLimit(req: Request, res: Response, next: NextFunction): void {
  const ip = getClientIp(req);
  const now = Date.now();
  if (loginAttempts.size > 5000) {
    for (const [key, item] of loginAttempts) {
      if (item.resetAt < now) loginAttempts.delete(key);
    }
    if (loginAttempts.size > 10000) loginAttempts.clear();
  }
  const entry = loginAttempts.get(ip);
  if (!entry || entry.resetAt < now) {
    loginAttempts.set(ip, { count: 1, resetAt: now + 15 * 60 * 1000 });
    next();
    return;
  }
  if (entry.count >= 15) {
    res.status(429).json({
      error: "Demasiados intentos. Espera unos minutos antes de intentar de nuevo.",
    });
    return;
  }
  entry.count += 1;
  next();
}
