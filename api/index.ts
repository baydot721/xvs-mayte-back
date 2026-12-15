import "dotenv/config";
import type { Request, Response } from "express";
import { app } from "../src/app.js";
import { ensureSchema } from "../src/db.js";
import { ensureBootstrapOwner } from "../src/users.js";

let ready: Promise<void> | null = null;

export default async function handler(req: Request, res: Response) {
  if (!ready)
    ready = (async () => {
      await ensureSchema();
      await ensureBootstrapOwner();
    })();
  try {
    await ready;
  } catch (error) {
    ready = null;
    console.error("DB init error:", error);
    res.status(500).json({ error: "Error interno del servidor" });
    return;
  }
  return app(req, res);
}
