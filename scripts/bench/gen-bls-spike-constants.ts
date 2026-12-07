/**
 * gen-bls-spike-constants.ts — generuje research/bls-spike/src/constants.rs (krok 3a).
 *
 * 1. Liczy prawdziwy dowod Groth16 na BLS12-381 (snarkjs, artefakty z circuits/build-bls12381/)
 *    dla stalego wejscia z fixture.ts i sprawdza go off-chain.
 * 2. Koduje klucz weryfikacyjny, dowod i wejscia publiczne w formacie syscalli SIMD-0388
 *    (big-endian, nieskompresowane: G1 = x||y po 48 B, G2 = x.c1||x.c0||y.c1||y.c0).
 * 3. Kontrola kodowania niezalezna od snarkjs: @noble/curves odczytuje te same bajty
 *    (format Zcash) i liczy rownanie Groth16 parowaniem. Jesli noble sie zgadza, to program
 *    on-chain dostaje poprawne bajty, a ewentualny blad bedzie po stronie syscalli.
 *
 * Uzycie: npm run bench:gen-bls-spike
 */

import * as fs from "fs";
import * as path from "path";
import * as snarkjs from "snarkjs";
import { bls12_381 } from "@noble/curves/bls12-381";
import { getVariant } from "./curves";
import { buildFixture } from "./fixture";

const ROOT = path.join(__dirname, "..", "..");
const OUT = path.join(ROOT, "research", "bls-spike", "src", "constants.rs");

/** Modul ciala bazowego Fq krzywej BLS12-381. */
const P = BigInt(
  "0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab"
);

const be = (x: bigint, len: number): number[] => {
  const h = x.toString(16).padStart(len * 2, "0");
  if (h.length > len * 2) throw new Error(`Liczba nie miesci sie w ${len} B`);
  return Array.from({ length: len }, (_, i) => parseInt(h.slice(i * 2, i * 2 + 2), 16));
};

/** snarkjs G1: [x, y, z] dziesietnie, z = 1 (afinicznie). */
function g1(p: string[]): number[] {
  if (p[2] !== "1") throw new Error("Punkt G1 w nieskonczonosci albo nieafiniczny");
  return [...be(BigInt(p[0]), 48), ...be(BigInt(p[1]), 48)];
}

/** snarkjs G2: [[x.c0, x.c1], [y.c0, y.c1], [1, 0]] -> BE: x.c1 || x.c0 || y.c1 || y.c0 (SIMD-0388). */
function g2(p: string[][]): number[] {
  if (p[2][0] !== "1" || p[2][1] !== "0") throw new Error("Punkt G2 w nieskonczonosci albo nieafiniczny");
  return [
    ...be(BigInt(p[0][1]), 48), ...be(BigInt(p[0][0]), 48),
    ...be(BigInt(p[1][1]), 48), ...be(BigInt(p[1][0]), 48),
  ];
}

const negG1 = (b: number[]): number[] => {
  const y = BigInt("0x" + Buffer.from(b.slice(48)).toString("hex"));
  return [...b.slice(0, 48), ...be(P - y, 48)];
};

function rustBytes(name: string, bytes: number[], doc: string): string {
  const rows: string[] = [];
  for (let i = 0; i < bytes.length; i += 16) {
    rows.push("    " + bytes.slice(i, i + 16).map((x) => "0x" + x.toString(16).padStart(2, "0")).join(", ") + ",");
  }
  return `/// ${doc}\npub const ${name}: [u8; ${bytes.length}] = [\n${rows.join("\n")}\n];\n`;
}

function rustArray(name: string, items: number[][], doc: string): string {
  const body = items
    .map((bytes, idx) => {
      const rows: string[] = [];
      for (let i = 0; i < bytes.length; i += 16) {
        rows.push("        " + bytes.slice(i, i + 16).map((x) => "0x" + x.toString(16).padStart(2, "0")).join(", ") + ",");
      }
      return `    // [${idx}]\n    [\n${rows.join("\n")}\n    ],`;
    })
    .join("\n");
  return `/// ${doc}\npub const ${name}: [[u8; ${items[0].length}]; ${items.length}] = [\n${body}\n];\n`;
}

// --- kontrola niezalezna: @noble/curves ---

const hex = (b: number[]) => Buffer.from(b).toString("hex");
const nG1 = (b: number[]) => bls12_381.G1.ProjectivePoint.fromHex(hex(b));
const nG2 = (b: number[]) => bls12_381.G2.ProjectivePoint.fromHex(hex(b));

function nobleCheck(pairs: [number[], number[]][]): boolean {
  const Fp12 = bls12_381.fields.Fp12;
  let acc = Fp12.ONE;
  for (const [a, b] of pairs) acc = Fp12.mul(acc, bls12_381.pairing(nG1(a), nG2(b), false));
  return Fp12.eql(Fp12.finalExponentiate(acc), Fp12.ONE);
}

async function main() {
  const v = getVariant("bls12381");
  for (const f of [v.wasm, v.zkey, v.vkey]) {
    if (!fs.existsSync(f)) throw new Error(`Brak ${f}. Uruchom: bash circuits/setup-variant.sh bls12381`);
  }

  const input = await buildFixture(v);
  const { proof, publicSignals } = await snarkjs.groth16.fullProve(input, v.wasm, v.zkey);
  const vk = JSON.parse(fs.readFileSync(v.vkey, "utf8"));
  if (!(await snarkjs.groth16.verify(vk, publicSignals, proof))) throw new Error("snarkjs: dowod niewazny");
  console.log("snarkjs: dowod BLS12-381 wazny, sygnaly publiczne:", publicSignals.length);

  const A = g1(proof.pi_a), B = g2(proof.pi_b), C = g1(proof.pi_c);
  const alpha = g1(vk.vk_alpha_1), beta = g2(vk.vk_beta_2), gamma = g2(vk.vk_gamma_2), delta = g2(vk.vk_delta_2);
  const ic = vk.IC.map(g1);
  const inputs = (publicSignals as string[]).map((s) => be(BigInt(s), 32));

  // Generatory (z noble, w tym samym kodowaniu) do testow syscalli
  const G1 = Array.from(bls12_381.G1.ProjectivePoint.BASE.toRawBytes(false));
  const G2 = Array.from(bls12_381.G2.ProjectivePoint.BASE.toRawBytes(false));
  const G1x2 = Array.from(bls12_381.G1.ProjectivePoint.BASE.double().toRawBytes(false));

  // Kontrola 1: noble odczytuje bajty snarkjs jako te same punkty (porownanie x)
  const ax = nG1(A).toAffine().x;
  if (ax !== BigInt(proof.pi_a[0])) throw new Error("noble: inna wspolrzedna x punktu A — zle kodowanie G1");

  // Kontrola 2: rownanie Groth16 w noble na DOKLADNIE tych bajtach, ktore dostanie program
  let vkx = nG1(ic[0]);
  inputs.forEach((s: number[], i: number) => {
    const k = BigInt("0x" + hex(s));
    if (k !== 0n) vkx = vkx.add(nG1(ic[i + 1]).multiply(k));
  });
  const vkxBytes = Array.from(vkx.toRawBytes(false));
  const okNoble = nobleCheck([[negG1(A), B], [alpha, beta], [vkxBytes, gamma], [C, delta]]);
  if (!okNoble) throw new Error("noble: rownanie Groth16 nie zachodzi — zle kodowanie G2 albo dowodu");
  console.log("noble: kodowanie zgodne, rownanie Groth16 zachodzi na bajtach dla programu");

  const rust =
    `//! constants.rs — AUTO-WYGENEROWANY przez scripts/bench/gen-bls-spike-constants.ts\n` +
    `//! NIE EDYTUJ RECZNIE. Kodowanie SIMD-0388 big-endian, nieskompresowane.\n` +
    `//! Zrodlo: circuits/build-bls12381/ (lokalny setup, tylko do pomiarow).\n\n` +
    rustBytes("G1_GEN", G1, "Generator G1.") + "\n" +
    rustBytes("G1_GEN_NEG", negG1(G1), "-G1 (y zamienione na p - y).") + "\n" +
    rustBytes("G1_GEN_DOUBLE", G1x2, "2 * G1 policzone off-chain (kontrola MUL/ADD).") + "\n" +
    rustBytes("G2_GEN", G2, "Generator G2.") + "\n" +
    rustBytes("VK_ALPHA_G1", alpha, "alpha (G1).") + "\n" +
    rustBytes("VK_BETA_G2", beta, "beta (G2).") + "\n" +
    rustBytes("VK_GAMMA_G2", gamma, "gamma (G2).") + "\n" +
    rustBytes("VK_DELTA_G2", delta, "delta (G2).") + "\n" +
    rustArray("VK_IC", ic, "IC[0] = staly czlon, IC[i+1] = wspolczynnik i-tego sygnalu publicznego.") + "\n" +
    rustBytes("PROOF_A", A, "Dowod: A (G1).") + "\n" +
    rustBytes("PROOF_B", B, "Dowod: B (G2).") + "\n" +
    rustBytes("PROOF_C", C, "Dowod: C (G1).") + "\n" +
    rustArray("PUBLIC_INPUTS", inputs, "Sygnaly publiczne (32 B big-endian): nullifier, vote_commitment, merkle_root, vote_id.");

  fs.writeFileSync(OUT, rust);
  console.log("Zapisano", path.relative(ROOT, OUT));

  for (const key of ["curve_bn128", "curve_bls12381"]) {
    const c = (globalThis as any)[key];
    if (c) await c.terminate();
  }
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
