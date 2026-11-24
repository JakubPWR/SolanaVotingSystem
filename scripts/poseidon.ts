/**
 * poseidon.ts
 *
 * Poseidon z circomlibjs — ta sama funkcja (te same stale BN254),
 * ktora liczy circomlib/circuits/poseidon.circom w obwodzie.
 * Gdyby klient uzywal innego hasha (np. SHA256), root drzewa nigdy
 * nie zgodzilby sie z tym, co liczy obwod, i kazdy dowod by sie wywalil.
 */

import { buildPoseidon } from "circomlibjs";
import type { HashFn } from "./merkle-tree";

/** Rzad ciala skalarow BN254 — wszystkie sygnaly obwodu sa modulo r. */
export const FIELD_R = BigInt(
  "21888242871839275222246405745257275088548364400416034343698204186575808495617"
);

let cached: HashFn | null = null;

/** Zwraca Poseidon jako (bigint[]) => bigint. buildPoseidon jest kosztowne, wiec cache. */
export async function getPoseidonHasher(): Promise<HashFn> {
  if (cached) return cached;
  const poseidon = await buildPoseidon();
  cached = (inputs: bigint[]) => poseidon.F.toObject(poseidon(inputs)) as bigint;
  return cached;
}
