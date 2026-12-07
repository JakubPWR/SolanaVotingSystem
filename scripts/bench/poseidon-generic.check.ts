/**
 * poseidon-generic.check.ts — sprawdza, ze makePoseidon(r_BN254) daje dokladnie
 * te same wyniki co circomlibjs (ktorego zgodnosc z obwodem potwierdzaja testy projektu).
 * Skoro dla BN254 obie implementacje sa rowne, to stale i kolejnosc operacji sa te same
 * co w poseidon.circom; dla innego r zmienia sie tylko cialo, w ktorym liczymy.
 *
 * Uzycie: npm run bench:check-poseidon
 */

import * as crypto from "crypto";
import { getPoseidonHasher } from "../poseidon";
import { makePoseidon } from "./poseidon-generic";
import { VARIANTS } from "./curves";

async function main() {
  const ref = await getPoseidonHasher();
  const gen = makePoseidon(VARIANTS.bn254.scalarModulus);
  const rnd = () => BigInt("0x" + crypto.randomBytes(31).toString("hex"));

  let n = 0;
  for (const arity of [1, 2]) {
    for (let i = 0; i < 50; i++) {
      const inputs = i === 0 ? Array(arity).fill(0n) : Array.from({ length: arity }, rnd);
      const a = ref(inputs);
      const b = gen(inputs);
      if (a !== b) throw new Error(`Niezgodnosc dla ${arity} wejsc: ${inputs.join(",")}\n circomlibjs=${a}\n generic=${b}`);
      n++;
    }
  }
  console.log(`OK: ${n} wynikow zgodnych z circomlibjs (BN254, 1 i 2 wejscia).`);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
