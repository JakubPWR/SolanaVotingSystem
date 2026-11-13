/**
 * merkle-tree.ts
 *
 * Drzewo Merkle zgodne z circuits/vote.circom:
 *   - lisc        = Poseidon(priv_key)      (liczy WYBORCA, nie organizator)
 *   - wezel       = Poseidon(left, right)
 *   - pusty lisc  = 0
 *   - pusty wezel na poziomie i = Poseidon(zeros[i-1], zeros[i-1])
 *
 * Drzewo nie zna zadnych kluczy prywatnych — przyjmuje gotowe liscie.
 * Funkcja hashujaca jest wstrzykiwana (w produkcji Poseidon z circomlibjs),
 * dzieki czemu logike drzewa mozna testowac bez kompilowania obwodu.
 */

/** Funkcja hashujaca na elementach ciala BN254. */
export type HashFn = (inputs: bigint[]) => bigint;

export interface MerklePath {
  /** Wezly "siostrzane" od liscia w gore (merkle_path w obwodzie). */
  path: bigint[];
  /** 0 = biezacy wezel po lewej, 1 = po prawej (merkle_indices w obwodzie). */
  indices: number[];
}

export class MerkleTree {
  readonly levels: number;
  private readonly hash: HashFn;
  private readonly zeros: bigint[];
  /** layers[0] = liscie, layers[levels][0] = root. Brakujace wezly = zeros[poziom]. */
  private readonly layers: bigint[][];

  constructor(levels: number, hash: HashFn) {
    this.levels = levels;
    this.hash = hash;

    this.zeros = [BigInt(0)];
    for (let i = 1; i <= levels; i++) {
      this.zeros.push(hash([this.zeros[i - 1], this.zeros[i - 1]]));
    }

    this.layers = Array.from({ length: levels + 1 }, () => [] as bigint[]);
  }

  /** Buduje drzewo z publicznej listy lisci (np. pobranej przez wyborce). */
  static fromLeaves(levels: number, hash: HashFn, leaves: bigint[]): MerkleTree {
    const tree = new MerkleTree(levels, hash);
    leaves.forEach((leaf) => tree.addLeaf(leaf));
    return tree;
  }

  get leaves(): readonly bigint[] {
    return this.layers[0];
  }

  /**
   * Dodaje lisc (= Poseidon(priv_key) policzony przez wyborce).
   * Przelicza tylko sciezke od nowego liscia do roota: `levels` hashy.
   */
  addLeaf(leaf: bigint): number {
    const index = this.layers[0].length;
    if (index >= 2 ** this.levels) {
      throw new Error(`Drzewo pelne (max ${2 ** this.levels} lisci)`);
    }
    this.layers[0].push(leaf);

    let current = index;
    for (let level = 0; level < this.levels; level++) {
      const parent = current >> 1;
      const left = this.node(level, parent * 2);
      const right = this.node(level, parent * 2 + 1);
      this.layers[level + 1][parent] = this.hash([left, right]);
      current = parent;
    }
    return index;
  }

  /** Wezel na danym poziomie; brakujacy = pusty wezel tego poziomu. */
  node(level: number, index: number): bigint {
    return this.layers[level][index] ?? this.zeros[level];
  }

  getRoot(): bigint {
    return this.node(this.levels, 0);
  }

  /** Pozycja liscia albo -1. Wyborca szuka tak SWOJEGO liscia lokalnie. */
  indexOf(leaf: bigint): number {
    return this.layers[0].indexOf(leaf);
  }

  getMerklePath(index: number): MerklePath {
    if (index < 0 || index >= this.layers[0].length) {
      throw new Error(`Brak liscia o indeksie ${index}`);
    }
    const path: bigint[] = [];
    const indices: number[] = [];

    let current = index;
    for (let level = 0; level < this.levels; level++) {
      path.push(this.node(level, current ^ 1)); // sasiad: ten sam rodzic, druga strona
      indices.push(current & 1);                // 1 = jestesmy prawym dzieckiem
      current >>= 1;
    }
    return { path, indices };
  }

  /**
   * Odtwarza root ze sciezki dokladnie tak jak obwod (Mux1 + Poseidon(2)).
   * Uzywane w testach i przez wyborce do sprawdzenia sciezki przed dowodem.
   */
  static computeRoot(leaf: bigint, { path, indices }: MerklePath, hash: HashFn): bigint {
    let computed = leaf;
    for (let i = 0; i < path.length; i++) {
      if (indices[i] !== 0 && indices[i] !== 1) {
        throw new Error(`merkle_indices[${i}] musi byc 0 albo 1`);
      }
      computed = indices[i] === 0
        ? hash([computed, path[i]])
        : hash([path[i], computed]);
    }
    return computed;
  }
}
