/**
 * proof-format.ts — konwersja dowodu snarkjs do 256-bajtowego formatu programu Solana.
 * Bez zaleznosci od Node (fs/path) — uzywane przez skrypty i przez przegladarke (web/).
 */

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

