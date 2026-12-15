import "dotenv/config";
import { app } from "./app.js";
import { ensureSchema } from "./db.js";
import { ensureBootstrapOwner } from "./users.js";

const port = Number(process.env.PORT || 3001);
const host = process.env.HOST || "0.0.0.0";

async function main() {
  await ensureSchema();
  await ensureBootstrapOwner();
  app.listen(port, host, () => {
    console.log(`Backend XV Mayte escuchando en http://${host}:${port}`);
  });
}

main().catch((error) => {
  console.error("No se pudo iniciar el backend:", error);
  process.exit(1);
});
