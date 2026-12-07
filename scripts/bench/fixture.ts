/**
 * fixture.ts — stale wejscie obwodu do pomiarow.
 *
 * Kazdy pomiar liczy dowod dla DOKLADNIE tych samych danych: klucze wyborcow,
 * salt i vote_id sa wyprowadzane deterministycznie z SHA-256 stalych napisow,
 * a nie losowane. Dzieki temu roznice czasow wynikaja z wariantu (krzywej),
 * a nie z danych.
 *
 * Hash drzewa musi liczyc w tym samym ciele co obwod: dla BN254 Poseidon z circomlibjs,
 * dla innych krzywych ten sam algorytm modulo r danej krzywej (poseidon-generic.ts).
 */

import * as crypto from "crypto";
import { MerkleTree, HashFn } from "../merkle-tree";
import { getPoseidonHasher } from "../poseidon";
import { makePoseidon } from "./poseidon-generic";
import type { CurveVariant } from "./curves";
import { TREE_LEVELS } from "../circuit-params";

/** Liczba zarejestrowanych wyborcow w drzewie (pojemnosc drzewa: 2^TREE_LEVELS = 64). */
export const FIXTURE_VOTERS = 8;
/** Indeks wyborcy, ktory glosuje w pomiarze. */
export const FIXTURE_VOTER_INDEX = 3;

/** 31 bajtow z SHA-256(label) jako liczba: < 2^248 < r, wiec zawsze poprawny element ciala. */
export function deterministicField(label: string): bigint {
  const hex = crypto.createHash("sha256").update(label).digest("hex").slice(0, 62);
  return BigInt("0x" + hex);
}

export interface CircuitInput {
  priv_key: string;
  vote: string;
  salt: string;
  merkle_path: string[];
  merkle_indices: string[];
  merkle_root: string;
  vote_id: string;
}

/** Poseidon zgodny z obwodem danego wariantu. */
export async function hasherFor(v: CurveVariant): Promise<HashFn> {
  return v.id === "bn254" ? getPoseidonHasher() : makePoseidon(v.scalarModulus);
}

export async function buildFixture(v: CurveVariant): Promise<CircuitInput> {
  const h = await hasherFor(v);

  const privKeys = Array.from({ length: FIXTURE_VOTERS }, (_, i) =>
    deterministicField(`anonvote-bench/voter/${i}`)
  );
  const leaves = privKeys.map((k) => h([k]));
  const tree = MerkleTree.fromLeaves(TREE_LEVELS, h, leaves);
  const { path, indices } = tree.getMerklePath(FIXTURE_VOTER_INDEX);

  return {
    priv_key: privKeys[FIXTURE_VOTER_INDEX].toString(),
    vote: "1",
    salt: deterministicField("anonvote-bench/salt").toString(),
    merkle_path: path.map(String),
    merkle_indices: indices.map(String),
    merkle_root: tree.getRoot().toString(),
    vote_id: deterministicField("anonvote-bench/poll").toString(),
  };
}
