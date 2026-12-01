/**
 * kdf.ts — z hasla wyprowadzamy DWA niezalezne klucze (jak w menedzerach hasel):
 *
 *   master   = PBKDF2-SHA256(haslo, sol_uzytkownika, 600 000 iteracji)
 *   authKey  = HKDF(master, "zkvote-auth")   -> wysylany do serwera (logowanie)
 *   vaultKey = HKDF(master, "zkvote-vault")  -> zostaje w przegladarce (AES-GCM sejfu)
 *
 * Z authKey nie da sie odtworzyc vaultKey (HKDF z innymi etykietami), wiec serwer
 * — nawet przy wycieku bazy — nie odszyfruje sejfu z kluczami ZK i saltami.
 * Konsekwencja: zapomniane haslo = sejf nie do odzyskania.
 */

const enc = new TextEncoder();

export const toHex = (b: ArrayBuffer | Uint8Array) =>
  Array.from(b instanceof Uint8Array ? b : new Uint8Array(b)).map((x) => x.toString(16).padStart(2, "0")).join("");

export const fromHex = (h: string) => new Uint8Array(h.match(/../g)!.map((x) => parseInt(x, 16)));

export function randomHex(bytes: number): string {
  return toHex(crypto.getRandomValues(new Uint8Array(bytes)));
}

export interface DerivedKeys {
  authKeyHex: string;
  vaultKey: CryptoKey;
}

export async function deriveKeys(password: string, saltHex: string, iterations: number): Promise<DerivedKeys> {
  const base = await crypto.subtle.importKey("raw", enc.encode(password.normalize("NFKC")), "PBKDF2", false, ["deriveBits"]);
  const master = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: fromHex(saltHex), iterations },
    base,
    256
  );
  const hkdfBase = await crypto.subtle.importKey("raw", master, "HKDF", false, ["deriveBits", "deriveKey"]);
  const hkdf = (info: string) => ({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(32), info: enc.encode(info) });

  const authKey = await crypto.subtle.deriveBits(hkdf("zkvote-auth"), hkdfBase, 256);
  // Klucz sejfu nie jest eksportowalny — skrypt na stronie moze go uzyc, ale nie odczytac
  const vaultKey = await crypto.subtle.deriveKey(
    hkdf("zkvote-vault"), hkdfBase, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]
  );
  return { authKeyHex: toHex(authKey), vaultKey };
}

export function passwordProblem(password: string): string | null {
  if (password.length < 10) return "Hasło musi mieć co najmniej 10 znaków.";
  if (/^(.)\1+$/.test(password)) return "Hasło nie może składać się z jednego powtórzonego znaku.";
  return null;
}
