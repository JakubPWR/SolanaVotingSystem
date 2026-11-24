/**
 * voter.ts — strona WYBORCY (uruchamiana na jego urzadzeniu).
 *
 * Podzial odpowiedzialnosci:
 *   wyborca     : losuje priv_key, liczy leaf = Poseidon(priv_key), zachowuje priv_key
 *   organizator : dostaje TYLKO leaf, buduje z lisci drzewo, publikuje root
 *
 * Z leaf nie da sie odtworzyc priv_key (Poseidon jest jednokierunkowy), wiec
 * organizator nie policzy nullifiera Poseidon(priv_key, vote_id) i nie powiaze
 * glosu z osoba ani nie zaglosuje za nikogo.
 */

import * as crypto from "crypto";
import type { HashFn } from "./merkle-tree";
import { MerkleTree } from "./merkle-tree";

export interface VoterIdentity {
  /** SEKRET. Nigdy nie wysylaj go organizatorowi ani na serwer. */
  privKey: bigint;
  /** Publiczny lisc drzewa. To jedyna wartosc, ktora trafia do organizatora. */
  leaf: bigint;
}

/** 31 losowych bajtow < 2^248 < r, wiec klucz jest zawsze poprawnym elementem ciala. */
export function generatePrivKey(): bigint {
  return BigInt("0x" + crypto.randomBytes(31).toString("hex"));
}

/** Lisc liczony identycznie jak w obwodzie: Poseidon(1)(priv_key). */
export function computeLeaf(privKey: bigint, hash: HashFn): bigint {
  return hash([privKey]);
}

export function createVoterIdentity(hash: HashFn): VoterIdentity {
  const privKey = generatePrivKey();
  return { privKey, leaf: computeLeaf(privKey, hash) };
}

/**
 * Przed glosowaniem wyborca pobiera CALA publiczna liste lisci i sam
 * odbudowuje drzewo. Gdyby prosil serwer o "sciezke dla liscia nr X",
 * zdradzilby swoja pozycje w drzewie.
 */
export function buildPathLocally(
  identity: VoterIdentity,
  publicLeaves: bigint[],
  levels: number,
  hash: HashFn,
  expectedRoot: bigint
) {
  const tree = MerkleTree.fromLeaves(levels, hash, publicLeaves);

  if (tree.getRoot() !== expectedRoot) {
    throw new Error("Lista lisci nie zgadza sie z rootem on-chain");
  }
  const index = tree.indexOf(identity.leaf);
  if (index < 0) {
    throw new Error("Twojego liscia nie ma w drzewie — nie jestes zarejestrowany");
  }
  return tree.getMerklePath(index);
}
