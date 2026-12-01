/**
 * db.ts — baza SQLite (wbudowane node:sqlite).
 *
 * Czego tu NIE ma (celowo): kluczy ZK wyborcow, saltow, tresci glosow. Sejf
 * wyborcy przechowujemy wylacznie jako szyfrogram — klucz do niego zna tylko
 * przegladarka (patrz web/src/lib/vault.ts).
 */

import { DatabaseSync } from "node:sqlite";
import * as fs from "fs";
import * as path from "path";

export type Db = DatabaseSync;

export function openDb(file: string): Db {
  if (file !== ":memory:") fs.mkdirSync(path.dirname(file), { recursive: true });
  const db = new DatabaseSync(file);
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA foreign_keys = ON;

    CREATE TABLE IF NOT EXISTS users (
      id          INTEGER PRIMARY KEY,
      username    TEXT NOT NULL UNIQUE COLLATE NOCASE,
      -- scrypt(authKey): authKey wylicza przegladarka z hasla (PBKDF2 + HKDF "auth").
      -- Haslo ani klucz sejfu nigdy tu nie trafiaja.
      auth_hash   TEXT NOT NULL,
      kdf_salt    TEXT NOT NULL,
      created_at  INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS sessions (
      token_hash  TEXT PRIMARY KEY,           -- sha256(token); sam token tylko w ciasteczku
      user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      expires_at  INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS vaults (
      user_id     INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
      ciphertext  TEXT NOT NULL,              -- AES-GCM, base64
      iv          TEXT NOT NULL,
      version     INTEGER NOT NULL,           -- kontrola rownoleglych zapisow (409)
      updated_at  INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS polls (
      id              TEXT PRIMARY KEY,       -- losowe id aplikacji (nie poll_id z lancucha)
      organizer_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      title           TEXT NOT NULL,
      question        TEXT NOT NULL,
      description     TEXT NOT NULL DEFAULT '',
      voting_secs     INTEGER NOT NULL,
      reveal_secs     INTEGER NOT NULL,
      manual_close    INTEGER NOT NULL,
      -- draft: edycja i zapraszanie; frozen: lista lisci zamknieta; open: konto na lancuchu
      status          TEXT NOT NULL DEFAULT 'draft',
      invite_code     TEXT NOT NULL UNIQUE,
      poll_pda        TEXT UNIQUE,
      chain_poll_id   TEXT,
      authority       TEXT,
      created_at      INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS participants (
      poll_id       TEXT NOT NULL REFERENCES polls(id) ON DELETE CASCADE,
      user_id       INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      leaf          TEXT,                     -- Poseidon(priv_key); NULL = zaproszony, bez klucza
      joined_at     INTEGER NOT NULL,
      registered_at INTEGER,
      PRIMARY KEY (poll_id, user_id)
    );
  `);
  return db;
}
