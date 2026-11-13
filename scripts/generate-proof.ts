/**
 * generate-proof.ts
 *
 * Skrypt do generowania ZK proof dla glosowania.
 * Uzycie: npx ts-node scripts/generate-proof.ts
 *
 * Wymaga:
 *   - skompilowanego circuit: circuits/vote.wasm + vote.zkey
 *   - npm install snarkjs @noble/hashes
 */

import { groth16 } from "snarkjs";
import * as crypto from "crypto";
import * as fs from "fs";
import * as path from "path";

// ============================================================
// Typy
// ============================================================

export interface VoteInput {
  priv_key: string;        // klucz prywatny wyborcy (hex lub liczba)
  vote: "0" | "1";        // glos
  salt: string;            // losowy salt (hex)
  merkle_path: string[];  // hasze siostrzane (20 elementow)
  merkle_indices: string[];// 0/1 na kazdym poziomie (20 elementow)
  merkle_root: string;    // publiczny root on-chain
  vote_id: string;        // adres Poll PDA jako liczba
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
  const ax = hexToBytes32(BigInt(proof.pi_a[0]));
  const ay = hexToBytes32(BigInt(proof.pi_a[1]));
  result.set(ax, 0);
  result.set(ay, 32);

  // proof_b: G2 punkt (x0, x1, y0, y1) po 32B
  // UWAGA: snarkjs zwraca [x1, x0] i [y1, y0] — odwracamy kolejnosc
  const bx0 = hexToBytes32(BigInt(proof.pi_b[0][1]));
  const bx1 = hexToBytes32(BigInt(proof.pi_b[0][0]));
  const by0 = hexToBytes32(BigInt(proof.pi_b[1][1]));
  const by1 = hexToBytes32(BigInt(proof.pi_b[1][0]));
  result.set(bx0, 64);
  result.set(bx1, 96);
  result.set(by0, 128);
  result.set(by1, 160);

  // proof_c: G1 punkt (x, y) po 32B
  const cx = hexToBytes32(BigInt(proof.pi_c[0]));
  const cy = hexToBytes32(BigInt(proof.pi_c[1]));
  result.set(cx, 192);
  result.set(cy, 224);

  return result;
}

function hexToBytes32(value: bigint): Uint8Array {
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
      "Nie znaleziono plikow circuit. Uruchom najpierw: npm run build:circuit"
    );
  }

  console.log("Generowanie ZK proof...");
  const startTime = Date.now();

  const { proof, publicSignals } = await groth16.fullProve(
    input,
    wasmPath,
    zkeyPath
  );

  const elapsed = Date.now() - startTime;
  console.log(`Proof wygenerowany w ${elapsed}ms`);
  console.log("Publiczne sygnaly:", publicSignals);

  // publicSignals = [nullifier, vote_commitment]
  // (merkle_root i vote_id sa public inputs, nie outputs)
  const [nullifierStr, voteCommitmentStr] = publicSignals;

  return {
    proofBytes:     serializeGroth16Proof(proof),
    nullifier:      fieldToBytes32(nullifierStr),
    merkleRoot:     fieldToBytes32(input.merkle_root),
    voteCommitment: fieldToBytes32(voteCommitmentStr),
  };
}

// ============================================================
// Budowanie Merkle tree (off-chain, przed glosowaniem)
// ============================================================

/**
 * Uproszczona implementacja Merkle tree z Poseidon hash.
 * W produkcji uzyj: @zk-kit/incremental-merkle-tree
 */
export class SimpleMerkleTree {
  private levels: number;
  private leaves: bigint[];
  private zeros: bigint[];
  private tree: bigint[][];

  constructor(levels: number) {
    this.levels = levels;
    this.leaves = [];
    // Wartosci domyslne dla pustych lisci (Poseidon(0))
    this.zeros = this.computeZeros(levels);
    this.tree = Array.from({ length: levels + 1 }, () => []);
  }

  private computeZeros(levels: number): bigint[] {
    const zeros: bigint[] = [0n];
    for (let i = 1; i <= levels; i++) {
      // W produkcji: zeros[i] = poseidon([zeros[i-1], zeros[i-1]])
      zeros.push(BigInt(`0x` + crypto.createHash("sha256")
        .update(zeros[i-1].toString())
        .digest("hex")));
    }
    return zeros;
  }

  addLeaf(privKey: bigint): number {
    // W produkcji: leaf = poseidon([privKey])
    const leaf = BigInt(`0x` + crypto.createHash("sha256")
      .update(privKey.toString())
      .digest("hex")) % (2n ** 254n);
    this.leaves.push(leaf);
    return this.leaves.length - 1;
  }

  getRoot(): bigint {
    if (this.leaves.length === 0) return this.zeros[this.levels];
    // Uproszczone — w produkcji pelna implementacja Poseidon Merkle tree
    return this.leaves.reduce((a, b) => (a ^ b) % (2n ** 254n));
  }

  getMerklePath(index: number): { path: bigint[]; indices: number[] } {
    const pathElements: bigint[] = [];
    const pathIndices: number[] = [];

    let currentIndex = index;
    for (let level = 0; level < this.levels; level++) {
      const isRight = currentIndex % 2 === 1;
      const siblingIndex = isRight ? currentIndex - 1 : currentIndex + 1;
      pathElements.push(this.leaves[siblingIndex] ?? this.zeros[level]);
      pathIndices.push(isRight ? 1 : 0);
      currentIndex = Math.floor(currentIndex / 2);
    }

    return { path: pathElements, indices: pathIndices };
  }
}

// ============================================================
// Przykladowe uzycie (demo)
// ============================================================

async function demo() {
  console.log("=== Demo: Generowanie proof dla glosowania ===\n");

  // 1. Budowanie Merkle tree z listą wyborcow
  const tree = new SimpleMerkleTree(20);
  const voterPrivKey = BigInt("0x" + crypto.randomBytes(31).toString("hex"));
  const voterIndex = tree.addLeaf(voterPrivKey);
  console.log(`Wyborca dodany do drzewa (index: ${voterIndex})`);

  // 2. Przygotowanie danych
  const root = tree.getRoot();
  const { path, indices } = tree.getMerklePath(voterIndex);
  const salt = BigInt("0x" + crypto.randomBytes(31).toString("hex"));
  const voteId = BigInt("0x1234567890abcdef"); // adres Poll PDA

  const input: VoteInput = {
    priv_key:       voterPrivKey.toString(),
    vote:           "1",
    salt:           salt.toString(),
    merkle_path:    path.map(p => p.toString()),
    merkle_indices: indices.map(i => i.toString()),
    merkle_root:    root.toString(),
    vote_id:        voteId.toString(),
  };

  console.log("\nInput dla circuit:");
  console.log("  merkle_root:", root.toString(16).slice(0, 16) + "...");
  console.log("  vote:       ", input.vote);

  // 3. Generowanie proof (wymaga skompilowanego circuit)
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
