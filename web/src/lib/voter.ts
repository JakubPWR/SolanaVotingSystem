/**
 * voter.ts — akcje wyborcy. Kolejnosc zapisow jest celowa: NAJPIERW sejf, potem
 * serwer/relayer. Przerwanie w polowie nie gubi klucza ani saltu, a ponowna proba
 * uzywa tego samego saltu i glosu (ten sam commitment i nullifier).
 */

import { PublicKey } from "@solana/web3.js";
import { relayReveal, relayVote } from "@shared/relayer-client";
import { api, PollView } from "./api";
import { fetchChainState, nullifierExists, rootOfChainPoll } from "./chain";
import { RELAYER_URL } from "./config";
import { Receipt, VaultData } from "./vault";

// snarkjs i circomlibjs (ok. 3 MB) ladujemy dopiero przy pierwszym uzyciu
const zk = () => import("./zk");

type UpdateVault = (mutate: (d: VaultData) => void) => Promise<VaultData>;

const hex = (b: Uint8Array) => Array.from(b).map((x) => x.toString(16).padStart(2, "0")).join("");

/** Generuje klucz ZK dla glosowania, zapisuje go w sejfie i rejestruje TYLKO lisc. */
export async function registerKey(poll: PollView, vault: VaultData, update: UpdateVault): Promise<void> {
  let secrets = vault.polls[poll.id];
  if (!secrets) {
    const { generatePrivKey, computeLeaf } = await zk();
    const privKey = generatePrivKey();
    const leaf = await computeLeaf(privKey);
    const saved = await update((d) => {
      // inne okno moglo juz wygenerowac klucz — wtedy go nie nadpisujemy
      d.polls[poll.id] ??= { privKey: privKey.toString(), leaf: leaf.toString() };
    });
    secrets = saved.polls[poll.id];
  }
  await api.post(`/api/polls/${poll.id}/leaf`, { leaf: secrets.leaf });
}

export type VoteProgress = (step: string) => void;

/** Glos: dowod w przegladarce -> paragon w sejfie -> relayer (bez ciasteczek sesji). */
export async function castVote(
  poll: PollView,
  vote: 0 | 1,
  vault: VaultData,
  update: UpdateVault,
  progress: VoteProgress
): Promise<void> {
  const secrets = vault.polls[poll.id];
  if (!secrets) throw new Error("W sejfie nie ma klucza do tego głosowania.");
  if (secrets.receipt?.castSignature) throw new Error("Twój głos jest już oddany.");
  if (!poll.pollPda) throw new Error("Głosowanie nie jest jeszcze otwarte.");

  // Ponowna proba po przerwaniu: ten sam glos i salt
  const pending = secrets.receipt;
  const finalVote = pending ? pending.vote : vote;

  progress("Pobieram listę uczestników i stan z łańcucha…");
  const [{ leaves }, chain] = await Promise.all([
    api.get<{ leaves: string[] }>(`/api/polls/${poll.id}/leaves`),
    fetchChainState(poll.pollPda),
  ]);
  if (!chain) throw new Error("Nie znaleziono głosowania na łańcuchu.");
  if (chain.phase !== "voting") throw new Error("Głosowanie już się zakończyło.");

  progress("Generuję dowód ZK w przeglądarce…");
  const { proveVote } = await zk();
  const { proof, saltHex } = await proveVote({
    privKey: BigInt(secrets.privKey),
    leaves: leaves.map(BigInt),
    onChainRoot: rootOfChainPoll(chain.poll),
    pollPda: new PublicKey(poll.pollPda),
    vote: finalVote,
    salt: pending ? BigInt("0x" + pending.salt) : undefined,
  });

  if (!pending) {
    progress("Zapisuję paragon (salt) w zaszyfrowanym sejfie…");
    const receipt: Receipt = {
      poll: poll.pollPda,
      vote: finalVote,
      salt: saltHex,
      voteCommitment: hex(proof.voteCommitment),
      nullifier: hex(proof.nullifier),
      revealEndsAt: chain.poll.revealEndsAt.toNumber(),
      createdAt: new Date().toISOString(),
    };
    await update((d) => {
      d.polls[poll.id].receipt ??= receipt;
    });
  }

  progress("Wysyłam głos przez relayera…");
  let signature: string;
  try {
    signature = await relayVote(RELAYER_URL, new PublicKey(poll.pollPda), proof);
  } catch (e) {
    // Moze glos jednak dotarl (np. timeout odpowiedzi) — sprawdzamy nullifier na lancuchu
    if (await nullifierExists(poll.pollPda, hex(proof.nullifier))) signature = "(potwierdzony na łańcuchu)";
    else throw e;
  }
  await update((d) => {
    const r = d.polls[poll.id].receipt;
    if (r) r.castSignature = signature;
  });
}

/** Ujawnienie z paragonu przez relayera — portfel wyborcy nie pojawia sie na lancuchu. */
export async function revealVote(poll: PollView, vault: VaultData, update: UpdateVault): Promise<void> {
  const receipt = vault.polls[poll.id]?.receipt;
  if (!receipt?.castSignature) throw new Error("Nie ma oddanego głosu do ujawnienia.");
  if (receipt.revealSignature) throw new Error("Głos jest już ujawniony.");
  const signature = await relayReveal(RELAYER_URL, {
    version: 1, poll: receipt.poll, vote: receipt.vote, salt: receipt.salt,
    voteCommitment: receipt.voteCommitment, nullifier: receipt.nullifier, createdAt: receipt.createdAt,
  });
  await update((d) => {
    const r = d.polls[poll.id]?.receipt;
    if (r) r.revealSignature = signature;
  });
}
