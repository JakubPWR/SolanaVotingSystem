/**
 * server/index.ts — uruchomienie API.
 *
 *   npm run server
 * Zmienne: PORT (3001), RPC_URL (http://127.0.0.1:8899), DATA_DIR (./.data),
 *          SECURE_COOKIES=1 za HTTPS.
 */

import * as fs from "fs";
import * as path from "path";
import { randomBytes } from "crypto";
import { openDb } from "./db";
import { createApp } from "./app";
import { solanaVerifier } from "./chain";

const PORT = Number(process.env.PORT || 3001);
const RPC_URL = process.env.RPC_URL || "http://127.0.0.1:8899";
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, "..", ".data");

/** Sekret serwera (falszywe sole dla nieistniejacych kont) — tworzony raz, plik 0600. */
function loadSecret(): string {
  const file = path.join(DATA_DIR, "server-secret");
  if (!fs.existsSync(file)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
    fs.writeFileSync(file, randomBytes(32).toString("hex"), { mode: 0o600 });
  }
  return fs.readFileSync(file, "utf8").trim();
}

const app = createApp({
  db: openDb(path.join(DATA_DIR, "app.sqlite")),
  chain: solanaVerifier(RPC_URL),
  secret: loadSecret(),
  secureCookies: process.env.SECURE_COOKIES === "1",
});

app.listen(PORT, "127.0.0.1", () => {
  console.log(`API: http://127.0.0.1:${PORT}  (RPC: ${RPC_URL}, dane: ${DATA_DIR})`);
});
