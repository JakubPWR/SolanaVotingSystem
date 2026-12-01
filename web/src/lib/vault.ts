/**
 * vault.ts — sejf wyborcy: klucze ZK i paragony glosow, szyfrowane w przegladarce.
 *
 * Serwer przechowuje wylacznie szyfrogram (AES-256-GCM). Klucz (vaultKey) powstaje
 * z hasla w przegladarce i nigdy jej nie opuszcza (kdf.ts). Dzieki temu sejf
 * dziala na kazdym urzadzeniu, na ktorym sie zalogujesz, a serwer go nie przeczyta.
 *
 * Zapisy sa wersjonowane: gdy sejf zmieni sie w innym oknie (409), wczytujemy
 * najnowsza wersje i ponownie nakladamy zmiane.
 */

import { api, ApiError } from "./api";

/** Paragon glosu — bez niego glosu nie da sie ujawnic (salt jest nie do odtworzenia). */
export interface Receipt {
  poll: string;            // adres Poll na lancuchu
  vote: 0 | 1;
  salt: string;            // 32 B hex, big-endian — to przyjmuje reveal_vote
  voteCommitment: string;  // hex
  nullifier: string;       // hex
  revealEndsAt: number;
  castSignature?: string;
  revealSignature?: string;
  createdAt: string;
}

/** Sekrety jednego glosowania. Osobny klucz ZK na glosowanie: liscie z roznych
 *  glosowan nie daja sie powiazac z ta sama osoba. */
export interface PollSecrets {
  privKey: string; // dziesietnie
  leaf: string;    // dziesietnie
  receipt?: Receipt;
}

export interface VaultData {
  v: 1;
  polls: Record<string, PollSecrets>; // klucz: id glosowania w aplikacji
}

const AAD = new TextEncoder().encode("zkvote-vault-v1");
const empty = (): VaultData => ({ v: 1, polls: {} });

const b64 = (b: ArrayBuffer | Uint8Array) => {
  const bytes = b instanceof Uint8Array ? b : new Uint8Array(b);
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s);
};
const unb64 = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

async function encrypt(data: VaultData, key: CryptoKey) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: AAD }, key, new TextEncoder().encode(JSON.stringify(data))
  );
  return { ciphertext: b64(ct), iv: b64(iv) };
}

async function decrypt(ciphertext: string, iv: string, key: CryptoKey): Promise<VaultData> {
  try {
    const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(iv), additionalData: AAD }, key, unb64(ciphertext));
    return JSON.parse(new TextDecoder().decode(pt));
  } catch {
    throw new Error("Nie udało się odszyfrować sejfu — złe hasło albo uszkodzone dane.");
  }
}

export async function loadVault(key: CryptoKey): Promise<{ data: VaultData; version: number }> {
  const r = await api.get<{ ciphertext: string | null; iv: string | null; version: number }>("/api/vault");
  if (!r.ciphertext || !r.iv) return { data: empty(), version: r.version };
  return { data: await decrypt(r.ciphertext, r.iv, key), version: r.version };
}

/**
 * Wczytuje najnowszy sejf, naklada zmiane i zapisuje. Przy konflikcie (zapis z innego
 * okna) powtarza na najnowszej wersji. Zwraca zapisany stan.
 */
export async function updateVault(key: CryptoKey, mutate: (d: VaultData) => void): Promise<VaultData> {
  for (let attempt = 0; attempt < 3; attempt++) {
    const { data, version } = await loadVault(key);
    mutate(data);
    try {
      await api.put("/api/vault", { ...(await encrypt(data, key)), expectedVersion: version });
      return data;
    } catch (e) {
      if (!(e instanceof ApiError && e.status === 409)) throw e;
    }
  }
  throw new Error("Nie udało się zapisać sejfu (ciągłe konflikty) — odśwież stronę.");
}
