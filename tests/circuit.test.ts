/**
 * circuit.test.ts — testy samego obwodu vote.circom (bez Solany).
 *
 * Liczymy tylko swiadka (wtns.calculate). Jesli jakis constraint (===) nie jest
 * spelniony, kalkulator swiadka rzuca wyjatek — nie ma potrzeby generowac dowodu.
 *
 * Uruchomienie (po bash circuits/setup-circuit.sh):
 *   npm run test:circuit
 */

import { assert } from "chai";
import * as fs from "fs";
import * as path from "path";
import * as snarkjs from "snarkjs";
import { MerkleTree, HashFn } from "../scripts/merkle-tree";
import { getPoseidonHasher, FIELD_R } from "../scripts/poseidon";
import { createVoterIdentity, generatePrivKey } from "../scripts/voter";

const LEVELS = 6; // = AnonVote(6) w circuits/vote.circom
const WASM = path.join(__dirname, "..", "circuits", "build", "vote.wasm");

const mod = (a: bigint) => ((a % FIELD_R) + FIELD_R) % FIELD_R;

function modPow(base: bigint, exp: bigint, m: bigint): bigint {
  let result = BigInt(1);
  base = mod(base);
  while (exp > BigInt(0)) {
    if (exp & BigInt(1)) result = (result * base) % m;
    base = (base * base) % m;
    exp >>= BigInt(1);
  }
  return result;
}
const inv = (a: bigint) => modPow(a, FIELD_R - BigInt(2), FIELD_R); // maly Fermat

function toInput(o: {
  privKey: bigint; path: bigint[]; indices: bigint[]; root: bigint;
}) {
  return {
    priv_key:       o.privKey.toString(),
    vote:           "1",
    salt:           generatePrivKey().toString(),
    merkle_path:    o.path.map(String),
    merkle_indices: o.indices.map(String),
    merkle_root:    o.root.toString(),
    vote_id:        "123456789",
  };
}

async function witnessOk(input: object): Promise<boolean> {
  try {
    await snarkjs.wtns.calculate(input, WASM, { type: "mem" });
    return true;
  } catch {
    return false;
  }
}

describe("circuit: vote.circom", function () {
  this.timeout(120_000);

  let hash: HashFn;
  let tree: MerkleTree;
  let voter: { privKey: bigint; leaf: bigint };

  before(async function () {
    if (!fs.existsSync(WASM)) {
      console.log("  (pomijam — brak circuits/build/vote.wasm, uruchom setup-circuit.sh)");
      this.skip();
    }
    hash = await getPoseidonHasher();
    voter = createVoterIdentity(hash);
    const leaves = [voter.leaf, ...Array.from({ length: 4 }, () => createVoterIdentity(hash).leaf)];
    tree = MerkleTree.fromLeaves(LEVELS, hash, leaves);
  });

  it("uczciwy wyborca z poprawna sciezka przechodzi", async () => {
    const { path: p, indices } = tree.getMerklePath(tree.indexOf(voter.leaf));
    const ok = await witnessOk(toInput({
      privKey: voter.privKey, path: p, indices: indices.map(BigInt), root: tree.getRoot(),
    }));
    assert.isTrue(ok);
  });

  it("osoba spoza listy z bitowymi indeksami jest odrzucana", async () => {
    const { path: p, indices } = tree.getMerklePath(0);
    const ok = await witnessOk(toInput({
      privKey: generatePrivKey(), path: p, indices: indices.map(BigInt), root: tree.getRoot(),
    }));
    assert.isFalse(ok);
  });

  it("ATAK: merkle_indices spoza {0,1} nie pozwala sfalszowac czlonkostwa", async () => {
    // Atakujacy ma dowolny klucz, ktorego NIE MA w drzewie
    const attackerKey = generatePrivKey();
    const path: bigint[] = [];
    const indices: bigint[] = [];

    // Poziomy 0..LEVELS-2: idzie w gore z byle jakimi sasiadami (s = 0)
    let computed = hash([attackerKey]);
    for (let i = 0; i < LEVELS - 1; i++) {
      path.push(BigInt(0));
      indices.push(BigInt(0));
      computed = hash([computed, BigInt(0)]);
    }

    // Ostatni poziom: dobiera sibling i s tak, by mux dal prawdziwe dzieci roota
    //   left  = c + s(p - c) = L*
    //   right = p - s(p - c) = R*   (bo left + right = c + p)
    const L = tree.node(LEVELS - 1, 0);
    const R = tree.node(LEVELS - 1, 1);
    const p = mod(L + R - computed);
    const s = mod((L - computed) * inv(p - computed));
    path.push(p);
    indices.push(s);

    // Sanity check: w czystej arytmetyce atak "dziala" — hash wychodzi rowny rootowi
    const left = mod(computed + s * (p - computed));
    const right = mod(p - s * (p - computed));
    assert.equal(hash([left, right]), tree.getRoot(), "atak zle skonstruowany");

    // ...ale obwod z constraintem bitowym musi go odrzucic
    const ok = await witnessOk(toInput({
      privKey: attackerKey, path, indices, root: tree.getRoot(),
    }));
    assert.isFalse(ok, "Obwod przyjal merkle_indices spoza {0,1} — brak constraintu bitowego!");
  });
});
