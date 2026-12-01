/**
 * app.ts — API aplikacji (konta, sejfy, glosowania, uczestnicy, zaproszenia).
 *
 * Granica prywatnosci:
 *   - serwer wie, KTO jest uprawniony do glosowania (kto zarejestrowal lisc),
 *   - serwer NIE wie, kto zaglosowal ani jak: glosy idą do relayera (osobny proces,
 *     zapytania bez ciasteczek), a klucze ZK i salty sa tylko w zaszyfrowanym sejfie.
 *
 * Ochrona: sesja w ciasteczku httpOnly + SameSite=Strict, naglowek X-ZKVote na
 * zapytaniach zmieniajacych stan (CSRF), limity prob logowania, walidacja wejscia.
 */

import express, { NextFunction, Request, Response } from "express";
import { randomBytes, randomUUID } from "crypto";
import type { Db } from "./db";
import { fakeKdfSalt, hashAuthKey, newToken, sha256, verifyAuthKey } from "./crypto";
import { ChainVerifier, VerificationError } from "./chain";
import { FIELD_R } from "../scripts/poseidon";

export const KDF_ITERATIONS = 600_000;
export const MAX_PARTICIPANTS = 64; // = Poll::MAX_VOTES (drzewo glebokosci 6)
const SESSION_TTL_SECS = 7 * 24 * 3600;
const MIN_VOTING_SECS = 60;
const MAX_PHASE_SECS = 30 * 24 * 3600;
const MIN_REVEAL_SECS_STRICT = 3600; // = Poll::MIN_REVEAL_WINDOW_SECS (bez manual_close)

export interface AppOptions {
  db: Db;
  chain: ChainVerifier;
  /** Sekret do fałszywych soli dla nieistniejacych kont (enumeracja). */
  secret: string;
  /** Ciasteczko z flaga Secure (za HTTPS). */
  secureCookies?: boolean;
  /** Limit rejestracji/logowan z jednego IP na 10 min (domyslnie 30). */
  authAttemptsPerIp?: number;
}

class HttpError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

const now = () => Math.floor(Date.now() / 1000);
const isHex = (s: unknown, bytes: number): s is string =>
  typeof s === "string" && new RegExp(`^[0-9a-f]{${bytes * 2}}$`).test(s);

function str(v: unknown, field: string, min: number, max: number): string {
  if (typeof v !== "string") throw new HttpError(400, `${field}: oczekiwano tekstu`);
  const t = v.trim();
  if (t.length < min || t.length > max) throw new HttpError(400, `${field}: dlugosc ${min}-${max} znakow`);
  return t;
}

function int(v: unknown, field: string, min: number, max: number): number {
  if (!Number.isInteger(v) || (v as number) < min || (v as number) > max) {
    throw new HttpError(400, `${field}: liczba calkowita ${min}-${max}`);
  }
  return v as number;
}

const USERNAME = /^[a-zA-Z0-9_.-]{3,32}$/;

/** Prosty limiter w pamieci: max `limit` zdarzen na klucz w oknie `windowSecs`. */
function limiter(limit: number, windowSecs: number) {
  const hits = new Map<string, number[]>();
  return (key: string) => {
    const t = now();
    const list = (hits.get(key) ?? []).filter((x) => x > t - windowSecs);
    if (list.length >= limit) throw new HttpError(429, "Za duzo prob — sprobuj za kilka minut");
    list.push(t);
    hits.set(key, list);
  };
}

export function createApp(opts: AppOptions) {
  const { db } = opts;
  const app = express();
  app.disable("x-powered-by");
  app.use(express.json({ limit: "1mb" }));

  const authLimit = limiter(opts.authAttemptsPerIp ?? 30, 600); // per IP: rejestracja + logowanie
  const failLimit = limiter(10, 900);      // per uzytkownik: nieudane logowania

  // ---------------- CSRF ----------------
  app.use((req, _res, next) => {
    if (req.method !== "GET" && req.method !== "HEAD" && req.get("X-ZKVote") !== "1") {
      return next(new HttpError(403, "Brak naglowka X-ZKVote"));
    }
    next();
  });

  // ---------------- sesja ----------------
  function readCookie(req: Request, name: string): string | undefined {
    const header = req.headers.cookie ?? "";
    for (const part of header.split(";")) {
      const [k, ...v] = part.trim().split("=");
      if (k === name) return decodeURIComponent(v.join("="));
    }
  }

  function setSession(res: Response, userId: number) {
    const token = newToken();
    db.prepare("INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)")
      .run(sha256(token), userId, now() + SESSION_TTL_SECS);
    res.setHeader("Set-Cookie",
      `sid=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${SESSION_TTL_SECS}${opts.secureCookies ? "; Secure" : ""}`);
  }

  function currentUser(req: Request): { id: number; username: string } | null {
    const token = readCookie(req, "sid");
    if (!token) return null;
    const row = db.prepare(`
      SELECT u.id, u.username FROM sessions s JOIN users u ON u.id = s.user_id
      WHERE s.token_hash = ? AND s.expires_at > ?`).get(sha256(token), now());
    return row ? { id: Number(row.id), username: String(row.username) } : null;
  }

  function requireUser(req: Request) {
    const u = currentUser(req);
    if (!u) throw new HttpError(401, "Zaloguj sie");
    return u;
  }

  const route = (fn: (req: Request, res: Response) => Promise<unknown> | unknown) =>
    (req: Request, res: Response, next: NextFunction) => {
      Promise.resolve(fn(req, res)).then((body) => {
        if (!res.headersSent) res.json(body ?? { ok: true });
      }).catch(next);
    };

  // ============================================================
  // Konta
  // ============================================================

  /** Parametry KDF dla loginu. Dla nieistniejacego konta — deterministyczna falszywa sol. */
  app.post("/api/auth/params", route((req) => {
    const username = str(req.body?.username, "username", 1, 64);
    const row = db.prepare("SELECT kdf_salt FROM users WHERE username = ?").get(username);
    return {
      kdfSalt: row ? String(row.kdf_salt) : fakeKdfSalt(opts.secret, username),
      iterations: KDF_ITERATIONS,
    };
  }));

  app.post("/api/auth/register", route((req, res) => {
    authLimit(`ip:${req.ip}`);
    const username = String(req.body?.username ?? "");
    if (!USERNAME.test(username)) throw new HttpError(400, "Nazwa: 3-32 znaki (litery, cyfry, _ . -)");
    const { kdfSalt, authKey } = req.body ?? {};
    if (!isHex(kdfSalt, 16) || !isHex(authKey, 32)) throw new HttpError(400, "Niepoprawne dane logowania");
    if (db.prepare("SELECT 1 FROM users WHERE username = ?").get(username)) {
      throw new HttpError(409, "Ta nazwa jest zajeta");
    }
    const r = db.prepare("INSERT INTO users (username, auth_hash, kdf_salt, created_at) VALUES (?, ?, ?, ?)")
      .run(username, hashAuthKey(authKey), kdfSalt, now());
    setSession(res, Number(r.lastInsertRowid));
    return { id: Number(r.lastInsertRowid), username };
  }));

  app.post("/api/auth/login", route((req, res) => {
    authLimit(`ip:${req.ip}`);
    const username = str(req.body?.username, "username", 1, 64);
    const { authKey } = req.body ?? {};
    const row = db.prepare("SELECT id, username, auth_hash FROM users WHERE username = ?").get(username);
    if (!isHex(authKey, 32) || !row || !verifyAuthKey(authKey, String(row.auth_hash))) {
      failLimit(`user:${username.toLowerCase()}`);
      throw new HttpError(401, "Niepoprawna nazwa lub haslo");
    }
    setSession(res, Number(row.id));
    return { id: Number(row.id), username: String(row.username) };
  }));

  app.post("/api/auth/logout", route((req, res) => {
    const token = readCookie(req, "sid");
    if (token) db.prepare("DELETE FROM sessions WHERE token_hash = ?").run(sha256(token));
    res.setHeader("Set-Cookie", "sid=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0");
  }));

  app.get("/api/me", route((req) => requireUser(req)));

  // ============================================================
  // Sejf (szyfrogram — serwer nie zna klucza)
  // ============================================================

  app.get("/api/vault", route((req) => {
    const u = requireUser(req);
    const row = db.prepare("SELECT ciphertext, iv, version FROM vaults WHERE user_id = ?").get(u.id);
    return row
      ? { ciphertext: row.ciphertext, iv: row.iv, version: Number(row.version) }
      : { ciphertext: null, iv: null, version: 0 };
  }));

  app.put("/api/vault", route((req, res) => {
    const u = requireUser(req);
    const { ciphertext, iv, expectedVersion } = req.body ?? {};
    if (typeof ciphertext !== "string" || ciphertext.length > 900_000 || !/^[A-Za-z0-9+/=]+$/.test(ciphertext)
      || typeof iv !== "string" || !/^[A-Za-z0-9+/=]{16}$/.test(iv) || !Number.isInteger(expectedVersion)) {
      throw new HttpError(400, "Niepoprawny sejf");
    }
    const row = db.prepare("SELECT version FROM vaults WHERE user_id = ?").get(u.id);
    const current = row ? Number(row.version) : 0;
    if (current !== expectedVersion) {
      res.status(409);
      return { error: "Sejf zmienil sie w innym oknie — wczytaj go ponownie", version: current };
    }
    db.prepare(`INSERT INTO vaults (user_id, ciphertext, iv, version, updated_at) VALUES (?, ?, ?, ?, ?)
      ON CONFLICT(user_id) DO UPDATE SET ciphertext = excluded.ciphertext, iv = excluded.iv,
      version = excluded.version, updated_at = excluded.updated_at`)
      .run(u.id, ciphertext, iv, current + 1, now());
    return { version: current + 1 };
  }));

  // ============================================================
  // Glosowania
  // ============================================================

  type PollRow = Record<string, any>;

  function getPoll(id: string): PollRow {
    const p = db.prepare("SELECT * FROM polls WHERE id = ?").get(String(id));
    if (!p) throw new HttpError(404, "Nie ma takiego glosowania");
    return p as PollRow;
  }

  function roleOf(p: PollRow, userId: number): "organizer" | "participant" | null {
    if (Number(p.organizer_id) === userId) return "organizer";
    return db.prepare("SELECT 1 FROM participants WHERE poll_id = ? AND user_id = ?").get(p.id, userId)
      ? "participant" : null;
  }

  function requireOrganizer(p: PollRow, userId: number) {
    if (Number(p.organizer_id) !== userId) throw new HttpError(403, "Tylko organizator");
  }

  function requireStatus(p: PollRow, ...allowed: string[]) {
    if (!allowed.includes(p.status)) {
      const msg: Record<string, string> = {
        draft: "Glosowanie jest jeszcze w przygotowaniu",
        frozen: "Lista uczestnikow jest juz zamknieta",
        open: "Glosowanie jest juz otwarte na lancuchu — listy nie da sie zmienic",
      };
      throw new HttpError(409, msg[p.status] ?? "Niedozwolone w tym stanie");
    }
  }

  /** Liscie w ustalonej kolejnosci — ta sama dla organizatora, wyborcow i weryfikacji. */
  function leavesOf(pollId: string): bigint[] {
    return db.prepare(`SELECT leaf FROM participants WHERE poll_id = ? AND leaf IS NOT NULL
      ORDER BY registered_at, user_id`).all(pollId).map((r) => BigInt(String(r.leaf)));
  }

  function counts(pollId: string) {
    const r = db.prepare(`SELECT COUNT(*) AS total, COUNT(leaf) AS registered
      FROM participants WHERE poll_id = ?`).get(pollId)!;
    return { participants: Number(r.total), registered: Number(r.registered) };
  }

  function view(p: PollRow, userId: number) {
    const role = roleOf(p, userId);
    if (!role) throw new HttpError(403, "Nie bierzesz udzialu w tym glosowaniu");
    const me = db.prepare("SELECT leaf FROM participants WHERE poll_id = ? AND user_id = ?").get(p.id, userId);
    const organizer = db.prepare("SELECT username FROM users WHERE id = ?").get(p.organizer_id)!;
    const base = {
      id: p.id,
      title: p.title,
      question: p.question,
      description: p.description,
      votingSecs: Number(p.voting_secs),
      revealSecs: Number(p.reveal_secs),
      manualClose: !!p.manual_close,
      status: p.status as "draft" | "frozen" | "open",
      pollPda: p.poll_pda as string | null,
      authority: p.authority as string | null,
      organizer: String(organizer.username),
      role,
      ...counts(p.id),
      me: me ? { participant: true, registered: me.leaf !== null } : { participant: false, registered: false },
    };
    if (role !== "organizer") return base;
    const participants = db.prepare(`SELECT u.id, u.username, p.leaf IS NOT NULL AS registered
      FROM participants p JOIN users u ON u.id = p.user_id WHERE p.poll_id = ? ORDER BY p.joined_at, u.id`)
      .all(p.id).map((r) => ({ userId: Number(r.id), username: String(r.username), registered: !!r.registered }));
    return { ...base, inviteCode: p.invite_code, participantsList: participants };
  }

  function validatePollInput(body: any) {
    const manualClose = body?.manualClose === true;
    const votingSecs = int(body?.votingSecs, "votingSecs", MIN_VOTING_SECS, MAX_PHASE_SECS);
    const revealSecs = int(body?.revealSecs, "revealSecs", manualClose ? 60 : MIN_REVEAL_SECS_STRICT, MAX_PHASE_SECS);
    return {
      title: str(body?.title, "Tytul", 3, 120),
      question: str(body?.question, "Pytanie", 3, 300),
      description: typeof body?.description === "string" ? str(body.description, "Opis", 0, 2000) : "",
      votingSecs, revealSecs, manualClose,
    };
  }

  app.get("/api/polls", route((req) => {
    const u = requireUser(req);
    const rows = db.prepare(`
      SELECT p.*, CASE WHEN p.organizer_id = ? THEN 'organizer' ELSE 'participant' END AS role,
        (SELECT leaf IS NOT NULL FROM participants WHERE poll_id = p.id AND user_id = ?) AS registered
      FROM polls p
      WHERE p.organizer_id = ? OR p.id IN (SELECT poll_id FROM participants WHERE user_id = ?)
      ORDER BY p.created_at DESC`).all(u.id, u.id, u.id, u.id);
    return rows.map((p: any) => ({
      id: p.id, title: p.title, status: p.status, role: p.role, pollPda: p.poll_pda,
      myRegistered: !!p.registered, ...counts(p.id),
    }));
  }));

  app.post("/api/polls", route((req) => {
    const u = requireUser(req);
    const v = validatePollInput(req.body);
    const id = randomUUID();
    db.prepare(`INSERT INTO polls (id, organizer_id, title, question, description, voting_secs, reveal_secs,
      manual_close, invite_code, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
      .run(id, u.id, v.title, v.question, v.description, v.votingSecs, v.revealSecs, v.manualClose ? 1 : 0,
        randomBytes(12).toString("base64url"), now());
    return view(getPoll(id), u.id);
  }));

  app.get("/api/polls/:id", route((req) => view(getPoll(req.params.id), requireUser(req).id)));

  app.patch("/api/polls/:id", route((req) => {
    const u = requireUser(req);
    const p = getPoll(req.params.id);
    requireOrganizer(p, u.id);
    requireStatus(p, "draft");
    const v = validatePollInput(req.body);
    db.prepare(`UPDATE polls SET title=?, question=?, description=?, voting_secs=?, reveal_secs=?, manual_close=?
      WHERE id = ?`).run(v.title, v.question, v.description, v.votingSecs, v.revealSecs, v.manualClose ? 1 : 0, p.id);
    return view(getPoll(p.id), u.id);
  }));

  app.delete("/api/polls/:id", route((req) => {
    const u = requireUser(req);
    const p = getPoll(req.params.id);
    requireOrganizer(p, u.id);
    requireStatus(p, "draft", "frozen");
    db.prepare("DELETE FROM polls WHERE id = ?").run(p.id);
  }));

  // ---------------- uczestnicy ----------------

  function addParticipant(p: PollRow, userId: number) {
    if (db.prepare("SELECT 1 FROM participants WHERE poll_id = ? AND user_id = ?").get(p.id, userId)) return;
    if (counts(p.id).participants >= MAX_PARTICIPANTS) {
      throw new HttpError(409, `Limit ${MAX_PARTICIPANTS} uczestnikow (drzewo Merkle glebokosci 6)`);
    }
    db.prepare("INSERT INTO participants (poll_id, user_id, joined_at) VALUES (?, ?, ?)").run(p.id, userId, now());
  }

  app.post("/api/polls/:id/participants", route((req) => {
    const u = requireUser(req);
    const p = getPoll(req.params.id);
    requireOrganizer(p, u.id);
    requireStatus(p, "draft");
    const username = str(req.body?.username, "Nazwa uzytkownika", 1, 64);
    const target = db.prepare("SELECT id FROM users WHERE username = ?").get(username);
    if (!target) throw new HttpError(404, `Nie ma uzytkownika "${username}"`);
    addParticipant(p, Number(target.id));
    return view(getPoll(p.id), u.id);
  }));

  app.delete("/api/polls/:id/participants/:userId", route((req) => {
    const u = requireUser(req);
    const p = getPoll(req.params.id);
    requireOrganizer(p, u.id);
    requireStatus(p, "draft");
    db.prepare("DELETE FROM participants WHERE poll_id = ? AND user_id = ?").run(p.id, Number(req.params.userId));
    return view(getPoll(p.id), u.id);
  }));

  app.get("/api/invites/:code", route((req) => {
    requireUser(req);
    const p = db.prepare(`SELECT p.id, p.title, p.status, u.username AS organizer FROM polls p
      JOIN users u ON u.id = p.organizer_id WHERE p.invite_code = ?`).get(String(req.params.code));
    if (!p) throw new HttpError(404, "Zaproszenie jest nieaktualne");
    return { pollId: p.id, title: p.title, status: p.status, organizer: p.organizer };
  }));

  app.post("/api/invites/:code/join", route((req) => {
    const u = requireUser(req);
    const p = db.prepare("SELECT * FROM polls WHERE invite_code = ?").get(String(req.params.code)) as PollRow;
    if (!p) throw new HttpError(404, "Zaproszenie jest nieaktualne");
    requireStatus(p, "draft");
    addParticipant(p, u.id);
    return { pollId: p.id };
  }));

  /**
   * UCZESTNIK rejestruje swoj lisc = Poseidon(priv_key). Klucz zostaje w przegladarce
   * (w zaszyfrowanym sejfie) — serwer dostaje wylacznie lisc.
   */
  app.post("/api/polls/:id/leaf", route((req) => {
    const u = requireUser(req);
    const p = getPoll(req.params.id);
    requireStatus(p, "draft");
    const me = db.prepare("SELECT leaf FROM participants WHERE poll_id = ? AND user_id = ?").get(p.id, u.id);
    if (!me) throw new HttpError(403, "Nie jestes uczestnikiem tego glosowania");
    if (me.leaf !== null) throw new HttpError(409, "Klucz do tego glosowania jest juz zarejestrowany");
    const leafStr = String(req.body?.leaf ?? "");
    if (!/^\d{1,80}$/.test(leafStr) || BigInt(leafStr) === BigInt(0) || BigInt(leafStr) >= FIELD_R) {
      throw new HttpError(400, "Lisc musi byc elementem pola BN254");
    }
    if (db.prepare("SELECT 1 FROM participants WHERE poll_id = ? AND leaf = ?").get(p.id, leafStr)) {
      throw new HttpError(409, "Ten lisc jest juz zarejestrowany");
    }
    db.prepare("UPDATE participants SET leaf = ?, registered_at = ? WHERE poll_id = ? AND user_id = ?")
      .run(leafStr, now(), p.id, u.id);
    return view(getPoll(p.id), u.id);
  }));

  // ---------------- zamrozenie listy i otwarcie ----------------

  app.post("/api/polls/:id/freeze", route((req) => {
    const u = requireUser(req);
    const p = getPoll(req.params.id);
    requireOrganizer(p, u.id);
    requireStatus(p, "draft");
    if (counts(p.id).registered === 0) throw new HttpError(409, "Nikt jeszcze nie zarejestrowal klucza");
    db.prepare("UPDATE polls SET status = 'frozen' WHERE id = ?").run(p.id);
    return view(getPoll(p.id), u.id);
  }));

  app.post("/api/polls/:id/unfreeze", route((req) => {
    const u = requireUser(req);
    const p = getPoll(req.params.id);
    requireOrganizer(p, u.id);
    requireStatus(p, "frozen");
    db.prepare("UPDATE polls SET status = 'draft' WHERE id = ?").run(p.id);
    return view(getPoll(p.id), u.id);
  }));

  /** Publiczna lista lisci — wyborca buduje z niej sciezke LOKALNIE (nie pyta o swoja pozycje). */
  app.get("/api/polls/:id/leaves", route((req) => {
    const p = getPoll(req.params.id);
    if (p.status === "draft") {
      throw new HttpError(409, "Lista uczestnikow nie jest jeszcze zamknieta");
    }
    if (p.status === "frozen") {
      const u = requireUser(req);
      if (!roleOf(p, u.id)) throw new HttpError(403, "Nie bierzesz udzialu w tym glosowaniu");
    }
    return { leaves: leavesOf(p.id).map(String) };
  }));

  /** Po zalozeniu konta Poll portfelem organizatora — serwer weryfikuje je na lancuchu. */
  app.post("/api/polls/:id/open", route(async (req) => {
    const u = requireUser(req);
    const p = getPoll(req.params.id);
    requireOrganizer(p, u.id);
    requireStatus(p, "frozen");
    const pollPda = str(req.body?.pollPda, "pollPda", 32, 44);
    if (db.prepare("SELECT 1 FROM polls WHERE poll_pda = ?").get(pollPda)) {
      throw new HttpError(409, "To konto na lancuchu jest juz przypisane do innego glosowania");
    }
    let opened;
    try {
      opened = await opts.chain.verifyOpenedPoll(pollPda, leavesOf(p.id));
    } catch (e) {
      if (e instanceof VerificationError) throw new HttpError(409, e.message);
      throw e;
    }
    db.prepare("UPDATE polls SET status = 'open', poll_pda = ?, chain_poll_id = ?, authority = ? WHERE id = ?")
      .run(pollPda, opened.chainPollId, opened.authority, p.id);
    return view(getPoll(p.id), u.id);
  }));

  // ---------------- publiczne ----------------

  app.get("/api/public/polls/:id", route((req) => {
    const p = getPoll(req.params.id);
    const organizer = db.prepare("SELECT username FROM users WHERE id = ?").get(p.organizer_id)!;
    return {
      id: p.id, title: p.title, question: p.question, description: p.description, status: p.status,
      pollPda: p.poll_pda, organizer: organizer.username, ...counts(p.id),
    };
  }));

  // ---------------- bledy ----------------
  app.use("/api", (_req, _res, next) => next(new HttpError(404, "Nie ma takiego endpointu")));
  // eslint-disable-next-line @typescript-eslint/no-unused-vars
  app.use((err: any, _req: Request, res: Response, _next: NextFunction) => {
    if (err instanceof HttpError) return res.status(err.status).json({ error: err.message });
    if (err?.type === "entity.parse.failed") return res.status(400).json({ error: "Niepoprawny JSON" });
    if (err?.type === "entity.too.large") return res.status(413).json({ error: "Za duze zapytanie" });
    console.error("[api]", err);
    res.status(500).json({ error: "Blad serwera" });
  });

  return app;
}
