/**
 * client.ts — wspolne klocki klienta dla demo (app/src), pokazu atakow i CLI
 * (scripts/manual-poll.ts): polaczenie, program, relayer, przygotowanie glosu,
 * sprzatanie po glosowaniu.
 */

import * as anchor from "@coral-xyz/anchor";
import {
  Connection, Keypair, LAMPORTS_PER_SOL, PublicKey,
} from "@solana/web3.js";
import * as fs from "fs";
import * as path from "path";
import type { VotingZk } from "../target/types/voting_zk";
import { generateVoteProof, TREE_LEVELS, VoteProof } from "./generate-proof";
import type { HashFn } from "./merkle-tree";
import { buildPathLocally, generatePrivKey, VoterIdentity } from "./voter";
import { voteIdFromPoll } from "./vote-id";
import { startRelayer, RunningRelayer } from "../relayer/server";

export const CLUSTER = process.env.CLUSTER || "http://127.0.0.1:8899";

/** = NullifierAccount::LEN i TX_FEE_REFUND w programie. */
export const NULLIFIER_ACCOUNT_LEN = 8 + 32 + 1;
export const TX_FEE_REFUND = 5_000;
/** Ile nullifierow zamykac w jednej transakcji close_nullifiers. */
const NULLIFIERS_PER_TX = 20;

const IDL_PATH = path.join(__dirname, "..", "target", "idl", "voting_zk.json");

export function loadIdl(): VotingZk {
  if (!fs.existsSync(IDL_PATH)) throw new Error("Brak IDL. Uruchom najpierw: anchor build");
  return JSON.parse(fs.readFileSync(IDL_PATH, "utf8")) as VotingZk;
}

/** Program, w ktorym transakcje podpisuje i oplaca `signer`. */
export function programFor(connection: Connection, signer: Keypair): anchor.Program<VotingZk> {
  const provider = new anchor.AnchorProvider(connection, new anchor.Wallet(signer), {
    commitment: "confirmed",
  });
  // Anchor 0.30: adres programu pochodzi z IDL (pole `address`)
  return new anchor.Program<VotingZk>(loadIdl(), provider);
}

export function loadKeypair(filePath: string): Keypair {
  return Keypair.fromSecretKey(Uint8Array.from(JSON.parse(fs.readFileSync(filePath, "utf8"))));
}

/** Wczytuje portfel z pliku, a jesli go nie ma — tworzy nowy (plik 0600). */
export function loadOrCreateKeypair(filePath: string): Keypair {
  if (fs.existsSync(filePath)) return loadKeypair(filePath);
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const kp = Keypair.generate();
  fs.writeFileSync(filePath, JSON.stringify(Array.from(kp.secretKey)), { mode: 0o600 });
  return kp;
}

/** Airdrop na localnecie/devnecie, gdy saldo spadnie ponizej `minSol`. */
export async function airdropIfNeeded(connection: Connection, pubkey: PublicKey, minSol = 1) {
  if ((await connection.getBalance(pubkey)) >= minSol * LAMPORTS_PER_SOL) return;
  const sig = await connection.requestAirdrop(pubkey, 2 * LAMPORTS_PER_SOL);
  await connection.confirmTransaction(sig, "confirmed");
}

export async function fundedKeypair(connection: Connection, sol = 2): Promise<Keypair> {
  const kp = Keypair.generate();
  const sig = await connection.requestAirdrop(kp.publicKey, sol * LAMPORTS_PER_SOL);
  await connection.confirmTransaction(sig, "confirmed");
  return kp;
}

/** Depozyt pokrywajacy koszty relayera: kazdy wyborca = cast_vote + reveal_vote. */
export async function depositFor(connection: Connection, voters: number): Promise<number> {
  const nullifierRent = await connection.getMinimumBalanceForRentExemption(NULLIFIER_ACCOUNT_LEN);
  return voters * (nullifierRent + 2 * TX_FEE_REFUND);
}

export const sol = (lamports: number) => `${(lamports / LAMPORTS_PER_SOL).toFixed(6)} SOL`;
export const short = (s: string) => s.slice(0, 12) + "...";
export const hex = (b: Uint8Array | number[]) => Buffer.from(b).toString("hex");

/**
 * Relayer: zewnetrzny (RELAYER_URL) albo uruchomiony w tym procesie z podanym
 * portfelem. `close()` wylacza tylko relayera uruchomionego tutaj.
 */
export async function useRelayer(
  connection: Connection,
  programId: PublicKey,
  keypair: Keypair
): Promise<{ url: string; label: string; close(): Promise<void> }> {
  if (process.env.RELAYER_URL) {
    return { url: process.env.RELAYER_URL, label: process.env.RELAYER_URL, close: async () => {} };
  }
  await airdropIfNeeded(connection, keypair.publicKey);
  const r: RunningRelayer = await startRelayer({
    connection,
    keypair,
    programId,
    maxDelayMs: Number(process.env.RELAY_DELAY_MS || 0),
  });
  return { url: r.url, label: `${r.publicKey.toBase58()} (w tym procesie)`, close: () => r.close() };
}

/**
 * WYBORCA: liczy sciezke z PUBLICZNEJ listy lisci (nie pyta nikogo o swoja pozycje),
 * sprawdza ja wzgledem roota z lancucha i generuje dowod. Zwraca dowod i salt.
 */
export async function prepareVote(opts: {
  hash: HashFn;
  identity: VoterIdentity;
  leaves: bigint[];
  pollPda: PublicKey;
  onChainRoot: bigint;
  vote: 0 | 1;
}): Promise<{ proof: VoteProof; salt: bigint }> {
  const { path: merklePath, indices } =
    buildPathLocally(opts.identity, opts.leaves, TREE_LEVELS, opts.hash, opts.onChainRoot);
  const salt = generatePrivKey();
  const proof = await generateVoteProof({
    priv_key:       opts.identity.privKey.toString(),
    vote:           opts.vote === 1 ? "1" : "0",
    salt:           salt.toString(),
    merkle_path:    merklePath.map(String),
    merkle_indices: indices.map(String),
    merkle_root:    opts.onChainRoot.toString(),
    vote_id:        voteIdFromPoll(opts.pollPda).toString(),
  });
  return { proof, salt };
}

export function nullifierAddress(programId: PublicKey, poll: PublicKey, nullifier: Uint8Array | Buffer): PublicKey {
  return PublicKey.findProgramAddressSync(
    [Buffer.from("nullifier"), poll.toBuffer(), Buffer.from(nullifier)],
    programId
  )[0];
}

/** Zamyka nullifiery sfinalizowanego glosowania partiami; zwraca odzyskane lamporty. */
export async function closeAllNullifiers(
  program: anchor.Program<VotingZk>,
  poll: PublicKey,
  authority: PublicKey,
  nullifiers: PublicKey[]
): Promise<number> {
  const conn = program.provider.connection;
  // Tylko te, ktore jeszcze istnieja (np. przy ponownym uruchomieniu)
  const infos = await conn.getMultipleAccountsInfo(nullifiers);
  const open = nullifiers.filter((_, i) => infos[i] !== null);
  const before = await conn.getBalance(authority);
  for (let i = 0; i < open.length; i += NULLIFIERS_PER_TX) {
    await program.methods
      .closeNullifiers()
      .accounts({ caller: program.provider.publicKey!, poll, authority } as any)
      .remainingAccounts(
        open.slice(i, i + NULLIFIERS_PER_TX).map((pubkey) => ({ pubkey, isWritable: true, isSigner: false }))
      )
      .rpc();
  }
  return (await conn.getBalance(authority)) - before;
}

/** Wyciaga nazwe bledu programu ("VotingEnded") albo komunikat relayera. */
export function errorReason(err: any): string {
  const text = String(err?.message ?? err) + "\n" + (err?.logs ?? err?.transactionLogs ?? []).join("\n");
  const code = text.match(/Error Code: (\w+)/);
  if (code) return code[1];
  if (/already in use/.test(text)) return "already in use (konto juz istnieje)";
  if (/Assert Failed/.test(text)) return "obwod ZK nie pozwala wygenerowac dowodu (Assert Failed — dane nie spelniaja ograniczen)";
  if (/ConstraintSeeds|seeds constraint/.test(text)) return "ConstraintSeeds (to nie jest konto tego organizatora)";
  const relayer = text.match(/Relayer odrzucil [^:]+: (.*)/);
  if (relayer) return relayer[1].split("\n")[0];
  return text.split("\n")[0].slice(0, 160);
}

/** snarkjs trzyma workery krzywej BN128 — bez tego proces sie nie konczy. */
export async function terminateSnarkjs() {
  const curve = (globalThis as any).curve_bn128;
  if (curve) await curve.terminate();
}
