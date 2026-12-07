/**
 * poseidon-generic.ts — Poseidon liczony DOKLADNIE tak jak `PoseidonEx` z
 * circomlib/circuits/poseidon.circom, ale modulo dowolne r (rzad ciala skalarow).
 *
 * Po co: circomlibjs liczy Poseidona tylko modulo r krzywej BN254. Obwod skompilowany
 * z `circom --prime bls12381` uzywa tych samych stalych (C, S, M, P), lecz liczy
 * modulo r krzywej BLS12-381. Klient musi wtedy liczyc liscie i korzen drzewa w tym
 * samym ciele, inaczej korzen nie zgodzi sie z obwodem i swiadek sie nie wygeneruje.
 *
 * Stale pochodza z circomlibjs (poseidon_constants_opt.json) — to te same liczby co
 * w circomlib/circuits/poseidon_constants.circom. Zgodnosc sprawdza test
 * `poseidon-generic.check.ts`: dla r = BN254 wynik musi byc identyczny z circomlibjs.
 *
 * UWAGA (do opisania w pracy): stale i liczba rund zostaly dobrane dla ciala BN254.
 * Modulo r krzywej BLS12-381 to nadal poprawna funkcja ciala, ale bez analizy
 * bezpieczenstwa dla tego ciala. Na liczbe constraintow i czasy pomiarow to nie wplywa.
 */

import * as path from "path";
import * as fs from "fs";
import type { HashFn } from "../merkle-tree";

interface RawConstants {
  C: string[][];
  S: string[][];
  M: string[][][];
  P: string[][][];
}

let raw: RawConstants | null = null;
function loadRaw(): RawConstants {
  if (!raw) {
    // Sciezka do pliku, bo package.json circomlibjs nie eksportuje src/ (require.resolve odmawia)
    const file = path.join(__dirname, "..", "..", "node_modules", "circomlibjs", "src", "poseidon_constants_opt.json");
    raw = JSON.parse(fs.readFileSync(file, "utf8"));
  }
  return raw!;
}

/** Jak w poseidon.circom: liczba rund czesciowych dla t = 2..17. */
const N_ROUNDS_P = [56, 57, 56, 60, 60, 63, 64, 63, 60, 66, 60, 65, 70, 60, 64, 68];
const N_ROUNDS_F = 8;

/** Zwraca Poseidon(inputs) modulo r jako HashFn zgodny z MerkleTree. */
export function makePoseidon(r: bigint): HashFn {
  const k = loadRaw();
  const mod = (x: bigint) => ((x % r) + r) % r;
  const pow5 = (x: bigint) => {
    const x2 = (x * x) % r;
    return (((x2 * x2) % r) * x) % r;
  };
  const cache = new Map<number, { C: bigint[]; S: bigint[]; M: bigint[][]; P: bigint[][] }>();
  const consts = (t: number) => {
    if (!cache.has(t)) {
      const i = t - 2;
      cache.set(t, {
        C: k.C[i].map((x) => mod(BigInt(x))),
        S: k.S[i].map((x) => mod(BigInt(x))),
        M: k.M[i].map((row) => row.map((x) => mod(BigInt(x)))),
        P: k.P[i].map((row) => row.map((x) => mod(BigInt(x)))),
      });
    }
    return cache.get(t)!;
  };

  return (inputs: bigint[]): bigint => {
    const t = inputs.length + 1;
    const nRoundsP = N_ROUNDS_P[t - 2];
    const half = N_ROUNDS_F / 2;
    const { C, S, M, P } = consts(t);

    // Ark: out[i] = in[i] + C[i + off]
    const ark = (s: bigint[], off: number) => s.map((x, i) => mod(x + C[i + off]));
    // Mix: out[i] = sum_j M[j][i] * in[j]
    const mix = (s: bigint[], m: bigint[][]) =>
      s.map((_, i) => mod(s.reduce((acc, x, j) => acc + m[j][i] * x, 0n)));
    const sigmaAll = (s: bigint[]) => s.map(pow5);

    // initialState = 0, potem wejscia
    let s = ark([0n, ...inputs.map(mod)], 0);

    // Pierwsza polowa rund pelnych (bez ostatniej)
    for (let rd = 0; rd < half - 1; rd++) {
      s = mix(ark(sigmaAll(s), (rd + 1) * t), M);
    }
    // Ostatnia runda pelna pierwszej polowy: mieszanie macierza P
    s = mix(ark(sigmaAll(s), half * t), P);

    // Rundy czesciowe (S-box tylko na s[0]) z rzadkimi macierzami S
    for (let rd = 0; rd < nRoundsP; rd++) {
      s[0] = mod(pow5(s[0]) + C[(half + 1) * t + rd]);
      const base = (t * 2 - 1) * rd;
      const s0 = s.reduce((acc, x, i) => acc + S[base + i] * x, 0n);
      const rest = s.slice(1).map((x, i) => mod(x + s[0] * S[base + t + i]));
      s = [mod(s0), ...rest];
    }

    // Druga polowa rund pelnych (bez ostatniej)
    for (let rd = 0; rd < half - 1; rd++) {
      s = mix(ark(sigmaAll(s), (half + 1) * t + nRoundsP + rd * t), M);
    }

    // Ostatnia runda: S-box i MixLast dla wyjscia 0
    s = sigmaAll(s);
    return mod(s.reduce((acc, x, j) => acc + M[j][0] * x, 0n));
  };
}
