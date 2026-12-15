import crypto from "node:crypto";
import type { NextFunction, Request, Response } from "express";
import jwt from "jsonwebtoken";

export const COOKIE_NAME = "xv_admin";
const TOKEN_TTL = "7d";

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

function getAdminUser(): string {
  return process.env.ADMIN_USER?.trim() || "admin";
}

function getAdminPassword(): string {
  const password = process.env.ADMIN_PASSWORD;
  if (!password) {
    if (process.env.NODE_ENV === "production") {
      throw new Error("Falta configurar ADMIN_PASSWORD en producción");
    }
    return "admin";
  }
  return password;
}

function safeEqual(a: string, b: string): boolean {
  const ha = crypto.createHash("sha256").update(a, "utf8").digest();
  const hb = crypto.createHash("sha256").update(b, "utf8").digest();
  return crypto.timingSafeEqual(ha, hb);
}

export function verifyCredentials(usuario: string, password: string): boolean {
  return safeEqual(usuario, getAdminUser()) && safeEqual(password, getAdminPassword());
}

export function signAdminToken(): string {
  return jwt.sign({ sub: "admin", usuario: getAdminUser(), role: "admin" }, getSecret(), {
    expiresIn: TOKEN_TTL,
  });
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

export function getAdminUserFromRequest(req: Request): string | null {
  const authHeader = req.headers.authorization;
  let token: string | undefined;
  if (authHeader && authHeader.startsWith("Bearer ")) {
    token = authHeader.slice("Bearer ".length).trim();
  }
  if (!token) {
    const cookies = (req as Request & { cookies?: Record<string, string> }).cookies;
    token = cookies?.[COOKIE_NAME];
  }
  if (!token) return null;
  try {
    const payload = jwt.verify(token, getSecret());
    if (typeof payload === "string" || payload.sub !== "admin") return null;
    return typeof payload.usuario === "string" ? payload.usuario : getAdminUser();
  } catch {
    return null;
  }
}

export function requireAdmin(req: Request, res: Response, next: NextFunction): void {
  const usuario = getAdminUserFromRequest(req);
  if (!usuario) {
    res.status(401).json({ error: "No autorizado. Inicia sesión nuevamente." });
    return;
  }
  (req as Request & { adminUser?: string }).adminUser = usuario;
  next();
}

// Límite simple en memoria para intentos de login
const loginAttempts = new Map<string, { count: number; resetAt: number }>();

function getClientIp(req: Request): string {
  return (
    (req.headers["x-forwarded-for"] as string | undefined)?.split(",")[0]?.trim() ||
    req.ip ||
    "unknown"
  );
}

export function resetLoginRateLimit(req: Request): void {
  loginAttempts.delete(getClientIp(req));
}

export function loginRateLimit(req: Request, res: Response, next: NextFunction): void {
  const ip = getClientIp(req);
  const now = Date.now();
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
