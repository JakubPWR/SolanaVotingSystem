/**
 * vote-id.ts — `vote_id` wiaze dowod ZK i nullifier z jednym glosowaniem.
 *
 *   nullifier = Poseidon(priv_key, vote_id)
 *
 * Program liczy vote_id sam z adresu Poll (vk::vote_id_from_poll) i podstawia
 * go do weryfikacji, wiec klient MUSI liczyc go identycznie — inaczej kazdy
 * dowod zostanie odrzucony (InvalidProof). Jedyne miejsce w kliencie, ktore to liczy.
 */

import { PublicKey } from "@solana/web3.js";

/**
 * Ile bajtow adresu Poll wchodzi do vote_id (= VOTE_ID_BYTES w vk.rs).
 * 31 bajtow = 248 bitow < r, wiec wynik zawsze jest elementem pola BN254.
 */
export const VOTE_ID_BYTES = 31;

/** Pierwsze 31 bajtow adresu Poll jako liczba big-endian. */
export function voteIdFromPoll(poll: PublicKey): bigint {
  return BigInt("0x" + poll.toBuffer().subarray(0, VOTE_ID_BYTES).toString("hex"));
}
