/**
 * crypto.ts — hashe hasel i sesji po stronie serwera (tylko wbudowany node:crypto).
 */

import { createHash, createHmac, randomBytes, scryptSync, timingSafeEqual } from "crypto";

// authKey jest juz wyprowadzony z hasla kosztownym PBKDF2 w przegladarce, wiec
// scrypt tutaj chroni glownie przed uzyciem wycieku bazy do logowania.
const SCRYPT = { N: 1 << 15, r: 8, p: 1, keylen: 32, maxmem: 64 * 1024 * 1024 };

export function hashAuthKey(authKeyHex: string): string {
  const salt = randomBytes(16);
  const hash = scryptSync(Buffer.from(authKeyHex, "hex"), salt, SCRYPT.keylen, SCRYPT);
  return `scrypt$${SCRYPT.N}$${SCRYPT.r}$${SCRYPT.p}$${salt.toString("hex")}$${hash.toString("hex")}`;
}

export function verifyAuthKey(authKeyHex: string, stored: string): boolean {
  const [kind, N, r, p, saltHex, hashHex] = stored.split("$");
  if (kind !== "scrypt") return false;
  const expected = Buffer.from(hashHex, "hex");
  const actual = scryptSync(Buffer.from(authKeyHex, "hex"), Buffer.from(saltHex, "hex"), expected.length, {
    N: Number(N), r: Number(r), p: Number(p), maxmem: SCRYPT.maxmem,
  });
  return timingSafeEqual(actual, expected);
}

export const newToken = () => randomBytes(32).toString("base64url");
export const sha256 = (s: string) => createHash("sha256").update(s).digest("hex");

/**
 * Sol KDF dla nieistniejacego uzytkownika: deterministyczna (HMAC z sekretu serwera),
 * zeby odpowiedz /auth/params nie zdradzala, czy dane konto istnieje.
 */
export function fakeKdfSalt(secret: string, username: string): string {
  return createHmac("sha256", secret).update(username.toLowerCase()).digest("hex").slice(0, 32);
}

/** Szybkie porownanie w stalym czasie dla napisow hex. */
export function hexEqual(a: string, b: string): boolean {
  const ba = Buffer.from(a, "hex"), bb = Buffer.from(b, "hex");
  return ba.length === bb.length && timingSafeEqual(ba, bb);
}
