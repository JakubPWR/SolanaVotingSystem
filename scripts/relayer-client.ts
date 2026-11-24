/**
 * relayer-client.ts — strona WYBORCY: wysyla glos przez relayera.
 *
 * Wyborca nie podpisuje cast_vote wlasnym portfelem, wiec jego adres nie pojawia
 * sie na lancuchu. Do relayera trafiaja tylko publiczne argumenty instrukcji
 * (dowod, nullifier, root, commitment) — nigdy priv_key ani salt.
 *
 * Uwaga: relayer widzi adres IP wyborcy. Dla pelnej anonimowosci laczyc sie
 * przez Tor/VPN.
 */

import { PublicKey } from "@solana/web3.js";
import type { VoteProof } from "./generate-proof";
import type { VoteReceipt } from "./vote-receipt";

const toHex = (bytes: Uint8Array) => Buffer.from(bytes).toString("hex");

/**
 * Wysyla glos przez relayera. Zwraca sygnature transakcji; rzuca blad z powodem odrzucenia.
 * Paragon z saltem (vote-receipt.ts) zapisz PRZED wywolaniem — bez saltu glosu nie da sie ujawnic.
 */
export async function relayVote(
  relayerUrl: string,
  poll: PublicKey,
  proof: VoteProof
): Promise<string> {
  const res = await fetch(`${relayerUrl.replace(/\/$/, "")}/relay`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      poll:           poll.toBase58(),
      proofBytes:     toHex(proof.proofBytes),
      nullifier:      toHex(proof.nullifier),
      merkleRoot:     toHex(proof.merkleRoot),
      voteCommitment: toHex(proof.voteCommitment),
    }),
  });

  return readSignature(res, "glos");
}

/**
 * Ujawnia glos przez relayera (po zamknieciu glosowania), na podstawie paragonu.
 * Relayer dostaje tylko (poll, vote, salt) — tresc glosu i tak staje sie publiczna
 * przy ujawnieniu, ale portfel wyborcy nie pojawia sie na lancuchu.
 */
export async function relayReveal(relayerUrl: string, receipt: VoteReceipt): Promise<string> {
  const res = await fetch(`${relayerUrl.replace(/\/$/, "")}/reveal`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ poll: receipt.poll, vote: receipt.vote, salt: receipt.salt }),
  });
  return readSignature(res, "ujawnienie");
}

async function readSignature(res: Response, what: string): Promise<string> {
  const body: any = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(`Relayer odrzucil ${what} (${res.status}): ${body.error ?? "brak opisu"}`);
  }
  return body.signature as string;
}
