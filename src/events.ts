import crypto from "node:crypto";
import { db } from "./db.js";

export type EventType =
  | "vista"
  | "apertura"
  | "clic_mapa"
  | "compartir"
  | "rsvp"
  | "rsvp_actualizado"
  | "rsvp_no_asistira";

export interface EventRecord {
  id: string;
  invitadoId: string | null;
  invitadoNombre: string;
  tipo: EventType;
  detalle: string | null;
  ip: string | null;
  userAgent: string | null;
  createdAt: string;
}

function mapEvent(row: Record<string, unknown>): EventRecord {
  return {
    id: String(row.id),
    invitadoId: row.invitado_id === null || row.invitado_id === undefined ? null : String(row.invitado_id),
    invitadoNombre: String(row.invitado_nombre),
    tipo: String(row.tipo) as EventType,
    detalle: row.detalle === null || row.detalle === undefined ? null : String(row.detalle),
    ip: row.ip === null || row.ip === undefined ? null : String(row.ip),
    userAgent: row.user_agent === null || row.user_agent === undefined ? null : String(row.user_agent),
    createdAt: String(row.created_at),
  };
}

const DEDUPE_SECONDS: Partial<Record<EventType, number>> = {
  vista: 300, // 5 minutos por invitado + IP + navegador
  apertura: 300,
  clic_mapa: 10,
  compartir: 60,
};

export async function recordEvent(input: {
  invitadoId: string | null;
  invitadoNombre: string;
  tipo: EventType;
  detalle?: string | null;
  ip?: string | null;
  userAgent?: string | null;
  dedupeSeconds?: number;
  forceNoDedupe?: boolean;
}): Promise<{ registrado: boolean; deduplicado: boolean }> {
  const now = new Date();
  const nowIso = now.toISOString();
  const ip = input.ip ?? null;
  const userAgent = input.userAgent ?? null;
  const dedupe = input.forceNoDedupe
    ? 0
    : input.dedupeSeconds ?? DEDUPE_SECONDS[input.tipo] ?? 0;

  if (dedupe > 0 && input.invitadoId) {
    const cutoff = new Date(now.getTime() - dedupe * 1000).toISOString();
    const existing = await db.execute({
      sql: `SELECT id FROM eventos
            WHERE invitado_id = ? AND tipo = ? AND COALESCE(ip, '') = COALESCE(?, '')
              AND COALESCE(user_agent, '') = COALESCE(?, '') AND created_at >= ?
            LIMIT 1`,
      args: [input.invitadoId, input.tipo, ip, userAgent, cutoff],
    });
    if (existing.rows.length > 0) {
      return { registrado: false, deduplicado: true };
    }
  }

  await db.execute({
    sql: "INSERT INTO eventos (id, invitado_id, invitado_nombre, tipo, detalle, ip, user_agent, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    args: [
      crypto.randomUUID(),
      input.invitadoId,
      input.invitadoNombre,
      input.tipo,
      input.detalle ?? null,
      ip,
      userAgent,
      nowIso,
    ],
  });
  return { registrado: true, deduplicado: false };
}

export interface GuestActivitySummary {
  invitadoId: string;
  nombre: string;
  vistas: number;
  aperturas: number;
  clicsMapa: number;
  rsvps: number;
  primeraVista: string | null;
  ultimaVista: string | null;
  ultimoEvento: string | null;
  ultimoDetalle: string | null;
}

export interface ActivityResult {
  eventos: EventRecord[];
  porInvitado: GuestActivitySummary[];
  resumen: {
    totalEventos: number;
    vistas: number;
    aperturas: number;
    rsvps: number;
    clicsMapa: number;
    invitadosConVista: number;
    invitadosQueAbrieron: number;
  };
}

export async function getActivity(filters: {
  invitadoId?: string;
  tipo?: string;
  buscar?: string;
  limite?: number;
  desde?: string;
  hasta?: string;
}): Promise<ActivityResult> {
  const result = await db.execute(
    "SELECT * FROM eventos ORDER BY created_at DESC LIMIT 5000",
  );
  const all = result.rows.map((r) => mapEvent(r as Record<string, unknown>));

  const byGuest = new Map<string, GuestActivitySummary>();
  for (const ev of all) {
    const key = ev.invitadoId ?? "sin-id";
    if (!byGuest.has(key)) {
      byGuest.set(key, {
        invitadoId: ev.invitadoId ?? "",
        nombre: ev.invitadoNombre,
        vistas: 0,
        aperturas: 0,
        clicsMapa: 0,
        rsvps: 0,
        primeraVista: null,
        ultimaVista: null,
        ultimoEvento: ev.createdAt,
        ultimoDetalle: ev.detalle,
      });
    }
    const g = byGuest.get(key)!;
    if (ev.tipo === "vista") {
      g.vistas += 1;
      if (!g.ultimaVista || ev.createdAt > g.ultimaVista) g.ultimaVista = ev.createdAt;
      if (!g.primeraVista || ev.createdAt < g.primeraVista) g.primeraVista = ev.createdAt;
    } else if (ev.tipo === "apertura") {
      g.aperturas += 1;
    } else if (ev.tipo === "clic_mapa") {
      g.clicsMapa += 1;
    } else if (ev.tipo.startsWith("rsvp")) {
      g.rsvps += 1;
    }
    if (!g.ultimoEvento || ev.createdAt > g.ultimoEvento) {
      g.ultimoEvento = ev.createdAt;
      g.ultimoDetalle = ev.detalle;
    }
  }

  const porInvitado = Array.from(byGuest.values()).sort((a, b) =>
    (b.ultimoEvento ?? "").localeCompare(a.ultimoEvento ?? ""),
  );

  const rsvpEvents = all.filter((e) => e.tipo.startsWith("rsvp"));
  const resumen = {
    totalEventos: all.length,
    vistas: all.filter((e) => e.tipo === "vista").length,
    aperturas: all.filter((e) => e.tipo === "apertura").length,
    rsvps: rsvpEvents.length,
    clicsMapa: all.filter((e) => e.tipo === "clic_mapa").length,
    invitadosConVista: new Set(all.filter((e) => e.tipo === "vista").map((e) => e.invitadoId)).size,
    invitadosQueAbrieron: new Set(all.filter((e) => e.tipo === "apertura").map((e) => e.invitadoId)).size,
  };

  let filtered = all;
  if (filters.invitadoId) {
    filtered = filtered.filter((e) => e.invitadoId === filters.invitadoId);
  }
  if (filters.tipo) {
    if (filters.tipo === "rsvp") {
      filtered = filtered.filter((e) => e.tipo.startsWith("rsvp"));
    } else {
      filtered = filtered.filter((e) => e.tipo === filters.tipo);
    }
  }
  if (filters.buscar) {
    const q = filters.buscar.toLowerCase();
    filtered = filtered.filter(
      (e) =>
        e.invitadoNombre.toLowerCase().includes(q) ||
        (e.detalle ?? "").toLowerCase().includes(q) ||
        (e.ip ?? "").toLowerCase().includes(q),
    );
  }
  if (filters.desde) {
    filtered = filtered.filter((e) => e.createdAt >= filters.desde!);
  }
  if (filters.hasta) {
    filtered = filtered.filter((e) => e.createdAt <= filters.hasta!);
  }

  const limite = Math.max(1, Math.min(2000, filters.limite ?? 300));
  return { eventos: filtered.slice(0, limite), porInvitado, resumen };
}
