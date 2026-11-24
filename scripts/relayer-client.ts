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

const toHex = (bytes: Uint8Array) => Buffer.from(bytes).toString("hex");

/** Wysyla glos przez relayera. Zwraca sygnature transakcji; rzuca blad z powodem odrzucenia. */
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

  const body: any = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(`Relayer odrzucil glos (${res.status}): ${body.error ?? "brak opisu"}`);
  }
  return body.signature as string;
}
