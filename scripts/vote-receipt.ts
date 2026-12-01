/**
 * vote-receipt.ts — strona WYBORCY: lokalny "paragon" glosu.
 *
 * Po zamknieciu glosowania wyborca musi ujawnic (vote, salt), zeby jego glos
 * zostal policzony (reveal_vote). Salt jest losowany przy oddawaniu glosu i NIE
 * da sie go odtworzyc — bez zapisanego saltu glos przepada. Dlatego paragon
 * zapisujemy PRZED wyslaniem glosu: jesli zapis sie nie uda, glos nie zostanie
 * wyslany; jesli wysylka sie nie uda, paragon bez sygnatury mozna wyslac ponownie.
 *
 * Paragon jest SEKRETEM: salt + vote ujawniaja tresc glosu, a nullifier/commitment
 * wiaza go z transakcja na lancuchu. Plik ma uprawnienia 0600 i lezy poza repo
 * (domyslnie ~/.solana-voting-zk/receipts). Paragon nie zawiera priv_key.
 *
 * Format: jeden plik JSON na glosowanie: <dir>/<pollPda>.json
 */

import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { hexToBytes32 } from "./generate-proof";
import type { VoteProof } from "./generate-proof";

export const RECEIPT_VERSION = 1;

export interface VoteReceipt {
  version: number;
  /** Adres Poll PDA (base58). */
  poll: string;
  vote: 0 | 1;
  /** Salt jako 32 bajty big-endian w hex — dokladnie to, co przyjmuje reveal_vote. */
  salt: string;
  /** Do sprawdzenia, ze (vote, salt) pasuje do glosu na lancuchu. */
  voteCommitment: string;
  nullifier: string;
  /** Sygnatura cast_vote — pusta, dopoki glos nie zostanie wyslany. */
  castSignature?: string;
  /** Sygnatura reveal_vote — pusta, dopoki glos nie zostanie ujawniony. */
  revealSignature?: string;
  /** Termin ujawnienia (unix, s) — po nim glosu nie da sie juz policzyc. */
  revealEndsAt?: number;
  createdAt: string;
}

export function defaultReceiptDir(): string {
  return process.env.VOTE_RECEIPT_DIR || path.join(os.homedir(), ".solana-voting-zk", "receipts");
}

function receiptPath(dir: string, poll: string): string {
  // Adres base58 nie zawiera "/" ani "..", ale sprawdzamy — nazwa pliku pochodzi z danych
  if (!/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(poll)) {
    throw new Error(`Niepoprawny adres glosowania: ${poll}`);
  }
  return path.join(dir, `${poll}.json`);
}

/** Buduje paragon z danych, ktore wyborca ma tuz po wygenerowaniu dowodu. */
export function createReceipt(
  poll: string,
  vote: 0 | 1,
  salt: bigint,
  proof: VoteProof,
  revealEndsAt?: number
): VoteReceipt {
  return {
    version:        RECEIPT_VERSION,
    poll,
    vote,
    salt:           Buffer.from(hexToBytes32(salt)).toString("hex"),
    voteCommitment: Buffer.from(proof.voteCommitment).toString("hex"),
    nullifier:      Buffer.from(proof.nullifier).toString("hex"),
    revealEndsAt,
    createdAt:      new Date().toISOString(),
  };
}

/**
 * Zapisuje paragon atomowo (plik tymczasowy + rename) z uprawnieniami 0600.
 * Nie nadpisuje paragonu z INNYM commitmentem — to bylby drugi glos w tym samym
 * glosowaniu i utrata saltu pierwszego.
 */
export function saveReceipt(receipt: VoteReceipt, dir = defaultReceiptDir()): string {
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const file = receiptPath(dir, receipt.poll);

  const existing = loadReceipt(receipt.poll, dir);
  if (existing && existing.voteCommitment !== receipt.voteCommitment) {
    throw new Error(
      `Istnieje juz paragon innego glosu w tym glosowaniu (${file}) — nie nadpisuje go`
    );
  }

  const tmp = `${file}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(receipt, null, 2), { mode: 0o600 });
  fs.renameSync(tmp, file);
  return file;
}

export function loadReceipt(poll: string, dir = defaultReceiptDir()): VoteReceipt | null {
  const file = receiptPath(dir, poll);
  if (!fs.existsSync(file)) return null;
  const receipt = JSON.parse(fs.readFileSync(file, "utf8")) as VoteReceipt;
  if (receipt.version !== RECEIPT_VERSION || receipt.poll !== poll) {
    throw new Error(`Uszkodzony albo nieobslugiwany paragon: ${file}`);
  }
  return receipt;
}

/**
 * Przypomnienie dla wyborcy: czy paragon wymaga jeszcze ujawnienia i ile zostalo czasu.
 * Zwraca null, gdy glos jest juz ujawniony albo paragon nie zna terminu.
 */
export function revealReminder(receipt: VoteReceipt, nowSec: number): string | null {
  if (receipt.revealSignature || receipt.revealEndsAt === undefined) return null;
  const left = receipt.revealEndsAt - nowSec;
  if (left <= 0) return "Termin ujawnienia minal — ten glos nie zostanie policzony.";
  const h = Math.floor(left / 3600), m = Math.floor((left % 3600) / 60);
  return `Pamietaj o ujawnieniu glosu: zostalo ${h > 0 ? `${h}h ` : ""}${m}m.`;
}

/** Dopisuje sygnature (cast/reveal) do istniejacego paragonu. */
export function updateReceipt(
  poll: string,
  patch: Pick<VoteReceipt, "castSignature"> | Pick<VoteReceipt, "revealSignature">,
  dir = defaultReceiptDir()
): VoteReceipt {
  const receipt = loadReceipt(poll, dir);
  if (!receipt) throw new Error(`Brak paragonu dla glosowania ${poll}`);
  const updated = { ...receipt, ...patch };
  saveReceipt(updated, dir);
  return updated;
}
