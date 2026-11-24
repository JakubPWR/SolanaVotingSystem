/**
 * generate-proof.ts
 *
 * Skrypt do generowania ZK proof dla glosowania.
 * Uzycie: npx ts-node scripts/generate-proof.ts
 *
 * Wymaga:
 *   - skompilowanego circuit: circuits/build/vote.wasm + vote.zkey
 *   - npm install snarkjs circomlibjs
 */

import { groth16 } from "snarkjs";
import * as fs from "fs";
import * as path from "path";
import { MerkleTree } from "./merkle-tree";
import { getPoseidonHasher } from "./poseidon";
import { createVoterIdentity, generatePrivKey, buildPathLocally } from "./voter";
import { voteIdFromPoll } from "./vote-id";
import { Keypair } from "@solana/web3.js";

export { MerkleTree } from "./merkle-tree";

export const TREE_LEVELS = 6; // 2^6 = 64 liscie (musi sie zgadzac z AnonVote(6) w vote.circom)

// ============================================================
// Typy
// ============================================================

export interface VoteInput {
  priv_key: string;         // klucz prywatny wyborcy (liczba dziesietna)
  vote: "0" | "1";         // glos
  salt: string;             // losowy salt
  merkle_path: string[];   // hasze siostrzane (TREE_LEVELS = 6 elementow)
  merkle_indices: string[];// 0/1 na kazdym poziomie (TREE_LEVELS = 6 elementow)
  merkle_root: string;     // publiczny root on-chain
  vote_id: string;         // voteIdFromPoll(pollPda) — 31 bajtow adresu Poll jako liczba
}

export interface VoteProof {
  proofBytes: Uint8Array;        // 256 bajtow dla Solany
  nullifier: Uint8Array;         // 32 bajty
  merkleRoot: Uint8Array;        // 32 bajty
  voteCommitment: Uint8Array;    // 32 bajty
}

// ============================================================
// Serializacja proof -> format Solana (256 bajtow)
// ============================================================

/**
 * Konwertuje proof z formatu snarkjs do 256-bajtowego formatu
 * wymaganego przez program Solana (alt_bn128 uncompressed affine).
 *
 * Format: proof_a (64B) || proof_b (128B) || proof_c (64B)
 */
export function serializeGroth16Proof(
  proof: { pi_a: string[]; pi_b: string[][]; pi_c: string[] }
): Uint8Array {
  const result = new Uint8Array(256);

  // proof_a: G1 punkt (x, y) po 32B
  result.set(hexToBytes32(BigInt(proof.pi_a[0])), 0);
  result.set(hexToBytes32(BigInt(proof.pi_a[1])), 32);

  // proof_b: G2 punkt — syscall oczekuje x.c1 || x.c0 || y.c1 || y.c0,
  // snarkjs zwraca [[x.c0, x.c1], [y.c0, y.c1]] — odwracamy kolejnosc w parach
  result.set(hexToBytes32(BigInt(proof.pi_b[0][1])), 64);
  result.set(hexToBytes32(BigInt(proof.pi_b[0][0])), 96);
  result.set(hexToBytes32(BigInt(proof.pi_b[1][1])), 128);
  result.set(hexToBytes32(BigInt(proof.pi_b[1][0])), 160);

  // proof_c: G1 punkt (x, y) po 32B
  result.set(hexToBytes32(BigInt(proof.pi_c[0])), 192);
  result.set(hexToBytes32(BigInt(proof.pi_c[1])), 224);

  return result;
}

export function hexToBytes32(value: bigint): Uint8Array {
  const hex = value.toString(16).padStart(64, "0");
  const bytes = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

function fieldToBytes32(value: string): Uint8Array {
  return hexToBytes32(BigInt(value));
}

// ============================================================
// Generowanie proof
// ============================================================

/**
 * Generuje ZK proof dla glosu.
 * Zwraca dane gotowe do wyslania w transakcji Solana.
 */
export async function generateVoteProof(input: VoteInput): Promise<VoteProof> {
  const wasmPath = path.join(__dirname, "..", "circuits", "build", "vote.wasm");
  const zkeyPath = path.join(__dirname, "..", "circuits", "build", "vote.zkey");

  if (!fs.existsSync(wasmPath) || !fs.existsSync(zkeyPath)) {
    throw new Error(
      "Nie znaleziono plikow circuit. Uruchom najpierw: bash circuits/setup-circuit.sh"
    );
  }

  console.log("Generowanie ZK proof...");
  const startTime = Date.now();

  const { proof, publicSignals } = await groth16.fullProve(input, wasmPath, zkeyPath);

  console.log(`Proof wygenerowany w ${Date.now() - startTime}ms`);

  // publicSignals = [nullifier, vote_commitment, merkle_root, vote_id]
  // (najpierw outputs, potem public inputs — ta sama kolejnosc co VK_IC w programie)
  const [nullifierStr, voteCommitmentStr] = publicSignals;

  return {
    proofBytes:     serializeGroth16Proof(proof),
    nullifier:      fieldToBytes32(nullifierStr),
    merkleRoot:     fieldToBytes32(input.merkle_root),
    voteCommitment: fieldToBytes32(voteCommitmentStr),
  };
}

// ============================================================
// Przykladowe uzycie (demo)
// ============================================================

async function demo() {
  console.log("=== Demo: Generowanie proof dla glosowania ===\n");
  const hash = await getPoseidonHasher();

  // 1. Wyborca: klucz zostaje u niego, organizatorowi oddaje tylko lisc
  const me = createVoterIdentity(hash);
  const otherLeaves = Array.from({ length: 3 }, () => createVoterIdentity(hash).leaf);

  // 2. Organizator: buduje drzewo z samych lisci i publikuje root
  const publicLeaves = [me.leaf, ...otherLeaves];
  const root = MerkleTree.fromLeaves(TREE_LEVELS, hash, publicLeaves).getRoot();

  // 3. Wyborca: odbudowuje drzewo lokalnie z publicznej listy i bierze swoja sciezke
  const { path: merklePath, indices } =
    buildPathLocally(me, publicLeaves, TREE_LEVELS, hash, root);

  const input: VoteInput = {
    priv_key:       me.privKey.toString(),
    vote:           "1",
    salt:           generatePrivKey().toString(),
    merkle_path:    merklePath.map((p) => p.toString()),
    merkle_indices: indices.map((i) => i.toString()),
    merkle_root:    root.toString(),
    // W prawdziwym glosowaniu: voteIdFromPoll(pollPda) ze scripts/vote-id.ts
    vote_id:        voteIdFromPoll(Keypair.generate().publicKey).toString(),
  };

  try {
    const voteProof = await generateVoteProof(input);
    console.log("\nProof wygenerowany:");
    console.log("  proofBytes (256B):", Buffer.from(voteProof.proofBytes).toString("hex").slice(0, 32) + "...");
    console.log("  nullifier:        ", Buffer.from(voteProof.nullifier).toString("hex").slice(0, 16) + "...");
    console.log("  voteCommitment:   ", Buffer.from(voteProof.voteCommitment).toString("hex").slice(0, 16) + "...");
  } catch (e: any) {
    console.log("\nDemo pominiete (brak skompilowanego circuit):", e.message);
  }
}

// Uruchom demo jezeli to glowny plik
if (require.main === module) {
  demo().catch(console.error);
}
