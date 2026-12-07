/**
 * bls-encoding.ts — kodowanie punktow BLS12-381 ze snarkjs do formatu syscalli SIMD-0388
 * (big-endian, nieskompresowane) i do kodu Rust.
 *
 *   G1 = x || y                      (po 48 B, razem 96 B)
 *   G2 = x.c1 || x.c0 || y.c1 || y.c0 (po 48 B, razem 192 B)
 *   dowod = A (G1) || B (G2) || C (G1) = 384 B
 *
 * Zgodnosc z formatem Zcash/SIMD-0388 sprawdza gen-bls-spike-constants.ts przez @noble/curves.
 */

export const BLS12_381_P = BigInt(
  "0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab"
);

export function beBytes(x: bigint, len: number): number[] {
  const h = x.toString(16).padStart(len * 2, "0");
  if (h.length > len * 2) throw new Error(`Liczba nie miesci sie w ${len} B`);
  return Array.from({ length: len }, (_, i) => parseInt(h.slice(i * 2, i * 2 + 2), 16));
}

/** snarkjs G1: [x, y, z] dziesietnie, z = 1 (afinicznie). */
export function g1Bls(p: string[]): number[] {
  if (p[2] !== "1") throw new Error("Punkt G1 w nieskonczonosci albo nieafiniczny");
  return [...beBytes(BigInt(p[0]), 48), ...beBytes(BigInt(p[1]), 48)];
}

/** snarkjs G2: [[x.c0, x.c1], [y.c0, y.c1], [1, 0]]. */
export function g2Bls(p: string[][]): number[] {
  if (p[2][0] !== "1" || p[2][1] !== "0") throw new Error("Punkt G2 w nieskonczonosci albo nieafiniczny");
  return [
    ...beBytes(BigInt(p[0][1]), 48), ...beBytes(BigInt(p[0][0]), 48),
    ...beBytes(BigInt(p[1][1]), 48), ...beBytes(BigInt(p[1][0]), 48),
  ];
}

/** Dowod snarkjs -> 384 B dla programu (wariant curve-bls12-381). */
export function serializeGroth16ProofBls(proof: { pi_a: string[]; pi_b: string[][]; pi_c: string[] }): Uint8Array {
  return Uint8Array.from([...g1Bls(proof.pi_a), ...g2Bls(proof.pi_b), ...g1Bls(proof.pi_c)]);
}

/** Stala Rust `pub const NAME: [u8; N]`. */
export function rustBytes(name: string, bytes: number[], doc: string): string {
  const rows: string[] = [];
  for (let i = 0; i < bytes.length; i += 16) {
    rows.push("    " + bytes.slice(i, i + 16).map((x) => "0x" + x.toString(16).padStart(2, "0")).join(", ") + ",");
  }
  return `/// ${doc}\npub const ${name}: [u8; ${bytes.length}] = [\n${rows.join("\n")}\n];\n`;
}

/** Stala Rust `pub const NAME: [[u8; N]; M]`; `lenExpr` pozwala wpisac np. "N_PUBLIC + 1". */
export function rustArray(name: string, items: number[][], doc: string, lenExpr?: string): string {
  const body = items
    .map((bytes, idx) => {
      const rows: string[] = [];
      for (let i = 0; i < bytes.length; i += 16) {
        rows.push("        " + bytes.slice(i, i + 16).map((x) => "0x" + x.toString(16).padStart(2, "0")).join(", ") + ",");
      }
      return `    // [${idx}]\n    [\n${rows.join("\n")}\n    ],`;
    })
    .join("\n");
  return `/// ${doc}\npub const ${name}: [[u8; ${items[0].length}]; ${lenExpr ?? items.length}] = [\n${body}\n];\n`;
}
