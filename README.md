# Backend XV Mayte — Invitados, confirmaciones, correo y Google Sheets

API en **Node + TypeScript + Express** con base de datos **libSQL/SQLite** (archivo local en desarrollo, [Turso](https://turso.tech) en producción).

## Comandos

```bash
npm install
cp .env.example .env   # ajusta credenciales, JWT_SECRET y correo
npm run dev            # http://localhost:3001
npm run build          # compila TypeScript
```

En local usa `DATABASE_URL=file:./data/invitados.db`; la base y las tablas se crean automáticamente.

## Variables de entorno

| Variable | Descripción |
|---|---|
| `PORT` | Puerto local (3001) |
| `DATABASE_URL` | `file:./data/invitados.db` o `libsql://<db>.turso.io` |
| `DATABASE_AUTH_TOKEN` | Token de Turso en producción |
| `ADMIN_USER` / `ADMIN_PASSWORD` | Credenciales del **primer usuario owner** que se crea al arrancar si aún no hay usuarios (cámbialas en producción) |
| `JWT_SECRET` | Secreto largo y aleatorio para firmar la sesión |
| `CORS_ORIGINS` | Dominios del frontend separados por coma (si no usas rewrite) |
| `NOTIFY_EMAILS` | Buzón o buzones que **reciben** los avisos de confirmación (separados por coma) |
| `FRONTEND_URL` | URL del frontend para el botón “Ver panel” en los correos |
| `RESEND_API_KEY` | Envío por Resend (recomendado en Vercel) |
| `MAIL_FROM` | Buzón del que **salen** los correos (remitente; en Resend debe estar verificado; en SMTP suele ser el mismo que `SMTP_USER`) |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_SECURE`, `SMTP_USER`, `SMTP_PASS` | Alternativa SMTP con nodemailer |
| `INVITADOS_SHEET_URL` | Opcional: URL pública inicial de Google Sheets/CSV (también se configura desde `/admin`) |
| `CRON_SECRET` | Opcional: protege `POST /api/cron/sincronizar-hoja` para sincronización programada |

Si no hay proveedor de correo configurado (`RESEND_API_KEY` o `SMTP_HOST`), los correos se imprimen en la consola del servidor como respaldo de desarrollo.

## Enlaces de invitado

```
https://<tu-frontend>/?invitacion=<token>
```

- El `token` es único, aleatorio y **no cambia** al editar nombre, pases o estado.
- El backend valida el token en cada consulta y en cada confirmación; el invitado no puede alterar su nombre ni su número de pases desde la URL.
- “Regenerar enlace” invalida el token anterior y genera uno nuevo.

## Endpoints

### Públicos
- `GET /api/health`
- `GET /api/invitados/:token` → `{ nombre, pases, confirmacion }`
- `POST /api/confirmaciones` → `{ token, asistentes, mensaje? }` (upsert; `0 ≤ asistentes ≤ pases`; envía correo de aviso)

- `POST /api/invitados/:token/eventos` → `{ tipo: "apertura" | "clic_mapa" | "compartir", detalle? }` (registra acciones para la bitácora; `vista` se registra automáticamente en `GET /api/invitados/:token`)

### Roles

- **`owner`** (administrador): acceso total.
- **`familia`** (cliente no técnico): ver invitados/estadísticas, agregar/editar/eliminar invitados y compartir enlaces.

### Admin (cookie `xv_admin` o `Authorization: Bearer <jwt>`)
**Disponibles para `owner` y `familia`:**
- `POST /api/auth/login` / `POST /api/auth/logout` / `GET /api/auth/me`
- `GET /api/admin/invitados?buscar=&estado=` → lista + estadísticas
- `POST /api/admin/invitados` → `{ nombre, pases }`
- `PATCH /api/admin/invitados/:id` → `{ nombre?, pases?, activo? }` (token fijo)
- `DELETE /api/admin/invitados/:id`
- `GET /api/admin/link-base` → `{ baseUrl }` configurado

**Solo `owner`:**
- `PUT /api/admin/link-base` → `{ baseUrl }` (dominio base de los enlaces personalizados)
- `POST /api/admin/invitados/:id/regenerar-token`
- `GET /api/admin/export.csv`
- `GET /api/admin/hoja` / `PUT /api/admin/hoja` → configurar URL pública de la hoja
- `POST /api/admin/hoja/sincronizar` → importar/actualizar invitados desde una hoja pública de Google Sheets (`docs.google.com`)
- `POST /api/admin/importar` → `{ csv }` (CSV/TSV pegado o subido)
- `POST /api/admin/enviar-resumen` → envía por correo el resumen actual de confirmaciones y pendientes
- `GET /api/admin/actividad?invitadoId=&tipo=&buscar=&limite=` → bitácora de eventos y resumen por invitado
- `GET/POST/PATCH/DELETE /api/admin/usuarios` → gestión de usuarios y roles
- `POST /api/cron/sincronizar-hoja` → sincronización programada (requiere `CRON_SECRET`)

## Bitácora / actividad

Cada evento guarda invitado, tipo, detalle, IP, user-agent y fecha:
- `vista`: al cargar el enlace personalizado (deduplicada 5 min por invitado + IP + navegador).
- `apertura`: al pulsar “Abrir invitación” (deduplicada 5 min).
- `clic_mapa`: al abrir Google Maps desde la imagen o el botón (Misa / Recepción).
- `rsvp`, `rsvp_actualizado`, `rsvp_no_asistira`: cada respuesta o cambio del invitado.
- `compartir`: reservado para acciones de compartir.

Los eventos no se borran al eliminar un invitado (se conserva el nombre snapshot). Visibles solo para `owner` en `/admin/actividad` y en el detalle de cada invitado.

## Importación y sincronización con Google Sheets

Columnas reconocidas (primera fila con encabezados): `nombre`, `pases` (también acepta `lugares`, `invitados`, `numero de invitados`, etc.), opcionalmente `token` y `activo`.

- Los invitados nuevos reciben un token seguro automático.
- Los existentes se identifican por `token` o por nombre normalizado (sin acentos/mayúsculas); se actualizan nombre/pases/activo **sin cambiar su enlace ni su confirmación**.
- Si un invitado ya confirmó más asistentes que los pases nuevos de la hoja, esa fila se reporta como error y no se modifica.
- No elimina invitados que no estén en la hoja.
- Soporta CSV con comas, punto y coma o tabuladores (TSV), con campos entre comillas.
- Para Google Sheets: comparte la hoja como “Cualquiera con el enlace puede ver” y pega el enlace normal en `/admin`; el backend lo convierte automáticamente a export CSV (incluye `gid` si es una pestaña específica).

## Despliegue en Vercel

1. Sube este repo a GitHub y créalo en Vercel. Se usa el soporte nativo de **Express en Vercel** (`src/app.ts` hace `export default app` y `vercel.json` fija `"framework": "express"`); no se necesita carpeta `api/` ni rewrites.
2. Crea una base en Turso y configura `DATABASE_URL`, `DATABASE_AUTH_TOKEN`, `ADMIN_USER`, `ADMIN_PASSWORD`, `JWT_SECRET`, `NOTIFY_EMAILS`, `FRONTEND_URL` y el proveedor de correo (`RESEND_API_KEY` o SMTP).
3. Configura `CORS_ORIGINS` con el dominio del frontend si no usas rewrite.
4. Opcional: configura un Cron de Vercel que llame a `POST /api/cron/sincronizar-hoja` con `Authorization: Bearer <CRON_SECRET>` para mantener la hoja sincronizada automáticamente.

## Seguridad

Medidas implementadas:

- **Contraseñas** con `scrypt` + sal aleatoria (comparación en tiempo constante) y mínimo 8 caracteres.
- **Sesiones** con JWT `HS256` en cookie `httpOnly`, `SameSite=Lax`, `Secure` en producción. El token incluye `token_version`: cambiar contraseña, rol o desactivar al usuario invalida sus sesiones al instante.
- **Autorización por rol** en cada endpoint (`requireAuth` / `requireOwner`) revalidando al usuario contra la base, no solo el JWT.
- **CSRF:** validación de `Origin` en peticiones mutantes de `/api/admin/*` y `/api/auth/*` + `SameSite=Lax`.
- **Fuerza bruta / abuso:** rate limit en login (15 intentos / 15 min por IP), invitaciones, eventos y RSVP; el login tarda lo mismo exista o no el usuario.
- **Cabeceras:** `X-Content-Type-Options`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Content-Security-Policy`, `Permissions-Policy`, `Cache-Control: no-store` y HSTS en producción. `x-powered-by` desactivado.
- **SSRF:** la sincronización con Google Sheets solo acepta `docs.google.com` / `docs.googleusercontent.com`, valida cada redirección y bloquea IPs privadas/internal.
- **XSS / inyección:** consultas SQL parametrizadas, validación con Zod, escape de HTML en correos y panel, y escape de fórmulas al exportar CSV (Excel/Sheets).
- **Tokens de invitados** de 96 bits aleatorios (`base64url`); la API pública solo devuelve nombre, pases y número de asistentes (no mensajes ni datos de otros invitados).
- **Secretos** solo por variables de entorno (`.env` ignorado por git); el servidor no arranca en producción sin `JWT_SECRET` ni `ADMIN_PASSWORD`.
- **Frontend:** CSP estricta sin scripts inline (`vercel.json`), `robots.txt` con `Disallow: /`.

Recomendaciones al desplegar:

- Usa contraseñas largas y únicas para `ADMIN_USER`/`ADMIN_PASSWORD`, y un `JWT_SECRET` aleatorio de al menos 32 bytes (por ejemplo `openssl rand -base64 48`).
- Define `CRON_SECRET` si usas el cron de sincronización y mándalo solo en `Authorization: Bearer`.
- Mantén `NODE_ENV=production` en Vercel y sirve todo por HTTPS.
- Prefiere el **rewrite same-origin** de Vercel (frontend `/api/*` → backend) para que la cookie de sesión sea de primera parte; si llamas directo al backend, define `CORS_ORIGINS` con el dominio exacto del frontend.
- En Vercel, el frontend debe tener el proyecto backend como rewrite o `PUBLIC_API_URL` apuntando a la API.
