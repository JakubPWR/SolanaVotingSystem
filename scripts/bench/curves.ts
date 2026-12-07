/**
 * curves.ts — warianty krzywych porownywane w czesci badawczej.
 *
 * Kazdy wariant ma wlasny katalog z artefaktami obwodu (.wasm, .zkey, .r1cs,
 * verification_key.json):
 *   bn254     — obecny stan projektu, artefakty z `bash circuits/setup-circuit.sh` (circuits/build/),
 *   bls12381  — artefakty z `bash circuits/setup-variant.sh bls12381` (circuits/build-bls12381/),
 *   bls12377  — tylko .r1cs i .wasm z `bash circuits/setup-variant.sh bls12377`; snarkjs nie zna
 *               tej krzywej, wiec setup, dowod i weryfikacje robi research/ark-bench (arkworks).
 */

import * as path from "path";

export interface CurveVariant {
  /** Identyfikator uzywany w nazwach plikow wynikow i w CSV. */
  id: string;
  /** Nazwa do tabel i wykresow w pracy. */
  label: string;
  /** Rzad ciala skalarow r (wszystkie sygnaly obwodu sa modulo r). */
  scalarModulus: bigint;
  /** Nazwa krzywej w snarkjs/ffjavascript (getCurveFromName); null = snarkjs jej nie obsluguje. */
  snarkjsCurve: string | null;
  /** Liczba bajtow jednej wspolrzednej punktu (cialo bazowe Fq): 32 dla BN254, 48 dla BLS12-x. */
  fieldBytes: number;
  /** Katalog artefaktow wariantu. */
  dir: string;
  wasm: string;
  zkey: string;
  vkey: string;
  r1cs: string;
}

const ROOT = path.join(__dirname, "..", "..");

function artifacts(dir: string) {
  const d = path.join(ROOT, "circuits", dir);
  return {
    dir: d,
    wasm: path.join(d, "vote.wasm"),
    zkey: path.join(d, "vote.zkey"),
    vkey: path.join(d, "verification_key.json"),
    r1cs: path.join(d, "vote.r1cs"),
  };
}

export const VARIANTS: Record<string, CurveVariant> = {
  bn254: {
    id: "bn254",
    label: "BN254",
    scalarModulus: BigInt(
      "21888242871839275222246405745257275088548364400416034343698204186575808495617"
    ),
    snarkjsCurve: "bn128",
    fieldBytes: 32,
    ...artifacts("build"),
  },
  bls12381: {
    id: "bls12381",
    label: "BLS12-381",
    scalarModulus: BigInt("0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001"),
    snarkjsCurve: "bls12381",
    fieldBytes: 48,
    ...artifacts("build-bls12381"),
  },
  bls12377: {
    id: "bls12377",
    label: "BLS12-377",
    scalarModulus: BigInt("0x12ab655e9a2ca55660b44d1e5c37b00159aa76fed00000010a11800000000001"),
    snarkjsCurve: null,
    fieldBytes: 48,
    ...artifacts("build-bls12377"),
  },
};

export function getVariant(id: string): CurveVariant {
  const v = VARIANTS[id];
  if (!v) {
    throw new Error(`Nieznana krzywa "${id}". Dostepne: ${Object.keys(VARIANTS).join(", ")}`);
  }
  return v;
}

/**
 * Rozmiary punktow i dowodu Groth16 w formacie nieskompresowanym (affine):
 * G1 = 2 wspolrzedne Fq, G2 = 2 wspolrzedne Fq2 = 4 x Fq, dowod = A(G1) + B(G2) + C(G1).
 */
export function pointSizes(v: CurveVariant) {
  const g1 = 2 * v.fieldBytes;
  const g2 = 4 * v.fieldBytes;
  return { g1Bytes: g1, g2Bytes: g2, proofBytes: 2 * g1 + g2 };
}
