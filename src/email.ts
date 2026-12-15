import nodemailer from "nodemailer";
import { getAllGuestsForAdmin } from "./db.js";

type Stats = {
  totalInvitados: number;
  pasesTotales: number;
  confirmados: number;
  personasConfirmadas: number;
  pendientes: number;
  noAsistiran: number;
  personasEsperadas: number;
};

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function getRecipients(): string[] {
  const raw = `${process.env.NOTIFY_EMAILS ?? ""},${process.env.ADMIN_EMAIL ?? ""}`;
  return Array.from(
    new Set(
      raw
        .split(",")
        .map((s) => s.trim())
        .filter((s) => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(s)),
    ),
  );
}

function getAdminUrl(): string | null {
  const explicit = process.env.ADMIN_URL?.trim();
  if (explicit) return explicit;
  const frontend = process.env.FRONTEND_URL?.trim();
  if (!frontend) return null;
  return `${frontend.replace(/\/+$/, "")}/admin`;
}

function getFromAddress(): string {
  const configured = process.env.MAIL_FROM?.trim();
  if (configured) return configured;
  const smtpUser = process.env.SMTP_USER?.trim();
  if (smtpUser) return `XV Mayte <${smtpUser}>`;
  return "XV Mayte <onboarding@resend.dev>";
}

async function sendMail(input: { subject: string; html: string; text: string }): Promise<{
  provider: "resend" | "smtp" | "log";
  skipped: boolean;
}> {
  const recipients = getRecipients();
  if (recipients.length === 0) {
    console.warn("[email] No hay destinatarios configurados (NOTIFY_EMAILS). Se omite envío.");
    return { provider: "log", skipped: true };
  }

  const resendKey = process.env.RESEND_API_KEY?.trim();
  if (resendKey) {
    const response = await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${resendKey}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        from: getFromAddress(),
        to: recipients,
        subject: input.subject,
        html: input.html,
        text: input.text,
      }),
    });
    if (!response.ok) {
      const detail = await response.text();
      throw new Error(`Resend respondió ${response.status}: ${detail.slice(0, 300)}`);
    }
    return { provider: "resend", skipped: false };
  }

  const smtpHost = process.env.SMTP_HOST?.trim();
  if (smtpHost) {
    const port = Number(process.env.SMTP_PORT || 587);
    const secure = process.env.SMTP_SECURE === "true" || port === 465;
    const transporter = nodemailer.createTransport({
      host: smtpHost,
      port,
      secure,
      auth:
        process.env.SMTP_USER && process.env.SMTP_PASS
          ? { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS }
          : undefined,
    });
    await transporter.sendMail({
      from: getFromAddress(),
      to: recipients.join(", "),
      subject: input.subject,
      html: input.html,
      text: input.text,
    });
    return { provider: "smtp", skipped: false };
  }

  // Desarrollo sin credenciales: se imprime el correo en consola
  console.log("\n[email:dev] (sin RESEND_API_KEY ni SMTP_HOST; no se envió realmente)");
  console.log(`Para: ${recipients.join(", ")}`);
  console.log(`Asunto: ${input.subject}`);
  console.log(input.text);
  console.log("[email:dev] fin\n");
  return { provider: "log", skipped: true };
}

function statsHtml(stats: Stats): string {
  const items: Array<[string, string | number]> = [
    ["Invitaciones registradas", stats.totalInvitados],
    ["Pases totales", stats.pasesTotales],
    ["Confirmados", stats.confirmados],
    ["Personas confirmadas", stats.personasConfirmadas],
    ["Pendientes", stats.pendientes],
    ["No asistirán", stats.noAsistiran],
  ];
  return `
    <table role="presentation" cellpadding="0" cellspacing="0" style="width:100%;border-collapse:separate;border-spacing:8px;margin:8px 0 18px;">
      <tr>
        ${items
          .slice(0, 3)
          .map(
            ([label, value]) => `
          <td style="width:33%;background:#f7f4ec;border:1px solid #e6dcc6;border-radius:10px;padding:12px;text-align:center;font-family:Arial,sans-serif;">
            <div style="font-size:24px;font-weight:700;color:#2f4636;">${escapeHtml(String(value))}</div>
            <div style="font-size:11px;letter-spacing:.08em;text-transform:uppercase;color:#8a8177;margin-top:4px;">${escapeHtml(label)}</div>
          </td>`,
          )
          .join("")}
      </tr>
      <tr>
        ${items
          .slice(3, 6)
          .map(
            ([label, value]) => `
          <td style="width:33%;background:#f7f4ec;border:1px solid #e6dcc6;border-radius:10px;padding:12px;text-align:center;font-family:Arial,sans-serif;">
            <div style="font-size:24px;font-weight:700;color:#2f4636;">${escapeHtml(String(value))}</div>
            <div style="font-size:11px;letter-spacing:.08em;text-transform:uppercase;color:#8a8177;margin-top:4px;">${escapeHtml(label)}</div>
          </td>`,
          )
          .join("")}
      </tr>
    </table>
  `;
}

function plainStats(stats: Stats): string {
  return [
    `Invitaciones registradas: ${stats.totalInvitados}`,
    `Pases totales: ${stats.pasesTotales}`,
    `Confirmados: ${stats.confirmados}`,
    `Personas confirmadas: ${stats.personasConfirmadas}`,
    `Pendientes: ${stats.pendientes}`,
    `No asistirán: ${stats.noAsistiran}`,
  ].join("\n");
}

function emailLayout(input: {
  preheader: string;
  title: string;
  badge?: string;
  badgeColor?: string;
  bodyHtml: string;
}): string {
  const adminUrl = getAdminUrl();
  return `<!doctype html>
<html lang="es">
  <head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head>
  <body style="margin:0;padding:24px 12px;background:#f4efe6;font-family:Georgia,'Times New Roman',serif;color:#1f1d1a;">
    <div style="max-width:560px;margin:0 auto;background:#fcf9f3;border:1px solid #d8c3a0;border-radius:14px;overflow:hidden;">
      <div style="padding:24px 28px 16px;text-align:center;border-bottom:1px solid #eadfcd;">
        <div style="font-size:11px;letter-spacing:.28em;text-transform:uppercase;color:#a88a55;font-family:Arial,sans-serif;">Mis XV años · Mayte Jesabel</div>
        <h1 style="margin:10px 0 0;font-size:24px;font-weight:400;color:#1f1d1a;">${escapeHtml(input.title)}</h1>
        ${input.badge ? `<div style="display:inline-block;margin-top:10px;padding:4px 12px;border-radius:999px;background:${input.badgeColor || "#2f4636"};color:#ffffff;font-size:11px;letter-spacing:.12em;text-transform:uppercase;font-family:Arial,sans-serif;">${escapeHtml(input.badge)}</div>` : ""}
      </div>
      <div style="padding:22px 28px 26px;">
        ${input.bodyHtml}
        ${
          adminUrl
            ? `<div style="text-align:center;margin-top:22px;"><a href="${escapeHtml(adminUrl)}" style="display:inline-block;padding:10px 20px;border-radius:999px;background:#2f4636;color:#f7f4ec;text-decoration:none;font-family:Arial,sans-serif;font-size:12px;letter-spacing:.12em;text-transform:uppercase;">Ver panel de invitados</a></div>`
            : ""
        }
        <p style="margin:22px 0 0;text-align:center;font-size:11px;color:#8a8177;font-family:Arial,sans-serif;">Aviso automático de la invitación de XV años de Mayte.</p>
      </div>
    </div>
  </main>
  <div style="display:none;max-height:0;overflow:hidden;">${escapeHtml(input.preheader)}</div>
  </body>
</html>`;
}

export async function notifyRsvpChange(input: {
  nombre: string;
  pases: number;
  asistentes: number;
  mensaje: string | null;
  actualizadoEn: string;
  esActualizacion: boolean;
}): Promise<{ provider: string; skipped: boolean }> {
  const all = await getAllGuestsForAdmin();
  const stats: Stats = {
    totalInvitados: all.length,
    pasesTotales: all.reduce((sum, g) => sum + g.pases, 0),
    confirmados: all.filter((g) => g.estado === "confirmado").length,
    personasConfirmadas: all.reduce((sum, g) => sum + (g.confirmacion?.asistentes ?? 0), 0),
    pendientes: all.filter((g) => g.estado === "pendiente").length,
    noAsistiran: all.filter((g) => g.estado === "no_asistira").length,
    personasEsperadas: all.reduce((sum, g) => sum + (g.confirmacion?.asistentes ?? 0), 0),
  };

  const noAsiste = input.asistentes === 0;
  const estadoTexto = noAsiste ? "No podrá asistir" : "Confirmado";
  const badgeColor = noAsiste ? "#8b5e5e" : "#2f4636";
  const asistentesTexto = noAsiste
    ? "0 asistentes"
    : `${input.asistentes} ${input.asistentes === 1 ? "asistente" : "asistentes"}`;
  const prefijo = input.esActualizacion ? "Actualización" : "Nueva respuesta";
  const subject = noAsiste
    ? `${prefijo} · ${input.nombre} no podrá asistir`
    : `${prefijo} · ${input.nombre} (${asistentesTexto})`;

  const fecha = new Date(input.actualizadoEn);
  const fechaTexto = Number.isNaN(fecha.getTime())
    ? input.actualizadoEn
    : fecha.toLocaleString("es-MX", {
        dateStyle: "medium",
        timeStyle: "short",
        timeZone: "America/Mexico_City",
      });

  const bodyHtml = `
    <div style="font-family:Arial,sans-serif;font-size:14px;line-height:1.55;color:#3b342e;">
      <p style="margin:0 0 12px;"><strong style="font-size:17px;color:#1f1d1a;">${escapeHtml(input.nombre)}</strong><br>
      Invitación con ${input.pases} ${input.pases === 1 ? "pase" : "pases"} · ${escapeHtml(estadoTexto)} · ${escapeHtml(asistentesTexto)}</p>
      ${
        input.mensaje
          ? `<div style="margin:10px 0 14px;padding:10px 14px;border-left:3px solid #c2a15a;background:#f7f4ec;font-style:italic;color:#4f4840;">“${escapeHtml(input.mensaje)}”</div>`
          : ""
      }
      <div style="font-size:12px;color:#8a8177;margin-bottom:6px;">Registrado: ${escapeHtml(fechaTexto)}</div>
      <h2 style="margin:20px 0 4px;font-size:15px;color:#1f1d1a;font-family:Georgia,serif;">Estatus actual de las confirmaciones</h2>
      ${statsHtml(stats)}
    </div>
  `;

  const text = [
    `${input.nombre} — ${estadoTexto} (${asistentesTexto})`,
    `Invitación con ${input.pases} ${input.pases === 1 ? "pase" : "pases"}`,
    input.mensaje ? `Mensaje: ${input.mensaje}` : "",
    `Registrado: ${fechaTexto}`,
    "",
    "Estatus actual:",
    plainStats(stats),
    getAdminUrl() ? `\nPanel: ${getAdminUrl()}` : "",
  ]
    .filter(Boolean)
    .join("\n");

  return sendMail({
    subject,
    html: emailLayout({
      preheader: subject,
      title: "Actualización de confirmaciones",
      badge: estadoTexto,
      badgeColor,
      bodyHtml,
    }),
    text,
  });
}

export async function notifySummary(): Promise<{ provider: string; skipped: boolean }> {
  const all = await getAllGuestsForAdmin();
  const stats: Stats = {
    totalInvitados: all.length,
    pasesTotales: all.reduce((sum, g) => sum + g.pases, 0),
    confirmados: all.filter((g) => g.estado === "confirmado").length,
    personasConfirmadas: all.reduce((sum, g) => sum + (g.confirmacion?.asistentes ?? 0), 0),
    pendientes: all.filter((g) => g.estado === "pendiente").length,
    noAsistiran: all.filter((g) => g.estado === "no_asistira").length,
    personasEsperadas: all.reduce((sum, g) => sum + (g.confirmacion?.asistentes ?? 0), 0),
  };
  const pendientes = all.filter((g) => g.estado === "pendiente").slice(0, 30);
  const subject = `Resumen de confirmaciones · ${stats.confirmados} confirmados, ${stats.personasConfirmadas} personas`;
  const fecha = new Date().toLocaleString("es-MX", {
    dateStyle: "long",
    timeStyle: "short",
    timeZone: "America/Mexico_City",
  });

  const bodyHtml = `
    <div style="font-family:Arial,sans-serif;font-size:14px;line-height:1.55;color:#3b342e;">
      <p style="margin:0 0 10px;color:#8a8177;font-size:12px;">Resumen generado el ${escapeHtml(fecha)}</p>
      ${statsHtml(stats)}
      <h2 style="margin:14px 0 6px;font-size:15px;color:#1f1d1a;font-family:Georgia,serif;">Pendientes de confirmar (${stats.pendientes})</h2>
      ${
        pendientes.length > 0
          ? `<ul style="margin:0;padding-left:18px;color:#4f4840;">${pendientes
              .map(
                (g) =>
                  `<li style="margin:3px 0;">${escapeHtml(g.nombre)} <span style="color:#8a8177;">(${g.pases} ${g.pases === 1 ? "pase" : "pases"})</span></li>`,
              )
              .join("")}</ul>${stats.pendientes > pendientes.length ? `<p style="margin:6px 0 0;color:#8a8177;font-size:12px;">y ${stats.pendientes - pendientes.length} más…</p>` : ""}`
          : `<p style="margin:0;color:#4f4840;">Todas las invitaciones ya tienen respuesta.</p>`
      }
    </div>
  `;

  const text = [
    `Resumen de confirmaciones — ${fecha}`,
    "",
    plainStats(stats),
    "",
    `Pendientes (${stats.pendientes}):`,
    pendientes.length > 0
      ? pendientes.map((g) => `- ${g.nombre} (${g.pases} pases)`).join("\n")
      : "Todas las invitaciones ya tienen respuesta.",
    getAdminUrl() ? `\nPanel: ${getAdminUrl()}` : "",
  ]
    .filter(Boolean)
    .join("\n");

  return sendMail({
    subject,
    html: emailLayout({
      preheader: subject,
      title: "Resumen de confirmaciones",
      badge: "Estatus actual",
      badgeColor: "#a88a55",
      bodyHtml,
    }),
    text,
  });
}
