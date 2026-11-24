/**
 * poll-address.ts — adres konta Poll (PDA).
 *
 *   seeds = [b"poll", authority, poll_id (u64 little-endian)]
 *
 * Jeden organizator (staly, znany portfel) moze miec wiele glosowan — rozni je
 * poll_id. Adres da sie wyliczyc z (organizator, poll_id), wiec wyborca/UI moze
 * znalezc glosowanie i sprawdzic, ze zalozyl je wlasciwy organizator.
 * MUSI odpowiadac seedom w programs/voting-zk/src/lib.rs (InitializePoll).
 */

import { PublicKey } from "@solana/web3.js";

export const U64_MAX = (BigInt(1) << BigInt(64)) - BigInt(1);

/** poll_id jako 8 bajtow little-endian (= poll_id.to_le_bytes() w Rust). */
export function pollIdSeed(pollId: bigint | number): Buffer {
  const id = BigInt(pollId);
  if (id < BigInt(0) || id > U64_MAX) {
    throw new Error(`poll_id poza zakresem u64: ${id}`);
  }
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64LE(id);
  return buf;
}

export function pollAddress(
  programId: PublicKey,
  authority: PublicKey,
  pollId: bigint | number
): PublicKey {
  return PublicKey.findProgramAddressSync(
    [Buffer.from("poll"), authority.toBuffer(), pollIdSeed(pollId)],
    programId
  )[0];
}
