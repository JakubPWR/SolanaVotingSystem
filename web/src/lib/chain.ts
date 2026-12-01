/**
 * chain.ts — odczyt glosowan z lancucha i transakcje organizatora (podpisuje portfel).
 */

import * as anchor from "@coral-xyz/anchor";
import { Connection, PublicKey, Transaction, VersionedTransaction } from "@solana/web3.js";
import idl from "@target/idl/voting_zk.json";
import type { VotingZk } from "@target/types/voting_zk";
import { pollAddress } from "@shared/poll-address";
import { chainNow, pollPhase, Phase } from "@shared/poll-phase";
import { NULLIFIER_ACCOUNT_LEN, RPC_URL, TX_FEE_REFUND } from "./config";

export const connection = new Connection(RPC_URL, "confirmed");

/** Minimalny interfejs portfela, ktory rozumie Anchor (Phantom, Solflare, portfel deweloperski). */
export interface WalletLike {
  publicKey: PublicKey;
  signTransaction<T extends Transaction | VersionedTransaction>(tx: T): Promise<T>;
  signAllTransactions<T extends Transaction | VersionedTransaction>(txs: T[]): Promise<T[]>;
}

const readonlyWallet: WalletLike = {
  publicKey: PublicKey.default,
  signTransaction: () => Promise.reject(new Error("Podłącz portfel")),
  signAllTransactions: () => Promise.reject(new Error("Podłącz portfel")),
};

export function programWith(wallet: WalletLike = readonlyWallet) {
  const provider = new anchor.AnchorProvider(connection, wallet as any, { commitment: "confirmed" });
  return new anchor.Program<VotingZk>(idl as VotingZk, provider);
}

export const readProgram = programWith();
export const PROGRAM_ID = readProgram.programId;

export type ChainPoll = NonNullable<Awaited<ReturnType<typeof readProgram.account.poll.fetchNullable>>>;

export interface ChainState {
  poll: ChainPoll;
  phase: Phase;
  now: number;
  /** Lamporty ponad rent konta (pozostaly depozyt). */
  depositLeft: number;
}

export async function fetchChainState(pollPda: string): Promise<ChainState | null> {
  const key = new PublicKey(pollPda);
  const [poll, info, now] = await Promise.all([
    readProgram.account.poll.fetchNullable(key),
    connection.getAccountInfo(key),
    chainNow(connection),
  ]);
  if (!poll || !info) return null;
  const reserve = await connection.getMinimumBalanceForRentExemption(info.data.length);
  return { poll, phase: pollPhase(poll, now), now, depositLeft: Math.max(0, info.lamports - reserve) };
}

export const rootOfChainPoll = (p: ChainPoll) => BigInt("0x" + Buffer.from(p.merkleRoot as number[]).toString("hex"));

/** Depozyt pokrywajacy koszty relayera: kazdy wyborca = cast_vote + reveal_vote. */
export async function depositFor(voters: number): Promise<number> {
  const rent = await connection.getMinimumBalanceForRentExemption(NULLIFIER_ACCOUNT_LEN);
  return voters * (rent + 2 * TX_FEE_REFUND);
}

/** ORGANIZATOR: zaklada konto Poll swoim portfelem. Terminy liczone od czasu lancucha. */
export async function openPollOnChain(opts: {
  wallet: WalletLike;
  root: bigint;
  voters: number;
  votingSecs: number;
  revealSecs: number;
  manualClose: boolean;
}): Promise<{ pollPda: PublicKey; signature: string }> {
  const program = programWith(opts.wallet);
  const chainPollId = BigInt(Date.now());
  const pollPda = pollAddress(program.programId, opts.wallet.publicKey, chainPollId);
  const now = await chainNow(connection);
  const votingEndsAt = now + opts.votingSecs;
  const signature = await program.methods
    .initializePoll(
      new anchor.BN(chainPollId.toString()),
      Array.from(Buffer.from(opts.root.toString(16).padStart(64, "0"), "hex")),
      new anchor.BN(await depositFor(opts.voters)),
      new anchor.BN(votingEndsAt),
      new anchor.BN(votingEndsAt + opts.revealSecs),
      opts.manualClose,
    )
    .accounts({ authority: opts.wallet.publicKey, poll: pollPda } as any)
    .rpc();
  return { pollPda, signature };
}

export async function endPhase(wallet: WalletLike, pollPda: string, which: "voting" | "reveal") {
  const program = programWith(wallet);
  const m = which === "voting" ? program.methods.endVoting() : program.methods.endReveal();
  return m.accounts({ authority: wallet.publicKey, poll: new PublicKey(pollPda) } as any).rpc();
}

/** Finalizacje moze wyslac kazdy portfel — pieniadze i tak trafiaja do organizatora. */
export async function finalizeOnChain(wallet: WalletLike, pollPda: string, authority: PublicKey) {
  const program = programWith(wallet);
  return program.methods
    .finalizePoll()
    .accounts({ caller: wallet.publicKey, poll: new PublicKey(pollPda), authority } as any)
    .rpc();
}

export async function nullifierExists(pollPda: string, nullifierHex: string): Promise<boolean> {
  const [pda] = PublicKey.findProgramAddressSync(
    [Buffer.from("nullifier"), new PublicKey(pollPda).toBuffer(), Buffer.from(nullifierHex, "hex")],
    PROGRAM_ID
  );
  return (await connection.getAccountInfo(pda)) !== null;
}

/** Czytelny powod bledu z transakcji/relayera. */
export function errorReason(err: any): string {
  const logs: string[] = err?.logs ?? err?.transactionLogs ?? [];
  const text = String(err?.message ?? err) + "\n" + logs.join("\n");
  const code = text.match(/Error Code: (\w+)\. Error Number: \d+\. Error Message: ([^\n."]+)/);
  if (code) return `${code[2]} (${code[1]})`;
  if (/already in use/.test(text)) return "To konto już istnieje (np. głos z tym nullifierem został już oddany).";
  if (/User rejected|rejected the request/i.test(text)) return "Transakcja odrzucona w portfelu.";
  if (/insufficient (lamports|funds)|Attempt to debit an account but found no record/i.test(text)) {
    return "Za mało SOL w portfelu na opłaty i depozyt.";
  }
  const relayer = text.match(/Relayer odrzucil [^:]+: ([^\n]*)/);
  if (relayer) return relayer[1];
  return text.split("\n")[0].slice(0, 200);
}
