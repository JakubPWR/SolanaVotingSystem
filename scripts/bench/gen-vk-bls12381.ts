/**
 * gen-vk-bls12381.ts — generuje programs/voting-zk/src/vk_constants_bls12_381.rs
 * z circuits/build-bls12381/verification_key.json (odpowiednik kroku 8 setup-circuit.sh
 * dla wariantu badawczego curve-bls12-381).
 *
 * Uzycie: npm run bench:gen-vk-bls12381   (po bash circuits/setup-variant.sh bls12381)
 */

import * as fs from "fs";
import * as path from "path";
import { getVariant } from "./curves";
import { g1Bls, g2Bls, rustArray, rustBytes } from "./bls-encoding";

const ROOT = path.join(__dirname, "..", "..");
const OUT = path.join(ROOT, "programs", "voting-zk", "src", "vk_constants_bls12_381.rs");

const v = getVariant("bls12381");
const vk = JSON.parse(fs.readFileSync(v.vkey, "utf8"));
if (vk.curve !== "bls12381" || vk.protocol !== "groth16") {
  throw new Error(`Oczekiwano groth16/bls12381, jest ${vk.protocol}/${vk.curve}`);
}

const rust =
  `//! vk_constants_bls12_381.rs — AUTO-WYGENEROWANY z circuits/build-bls12381/verification_key.json\n` +
  `//! NIE EDYTUJ RECZNIE — uruchom: npm run bench:gen-vk-bls12381\n` +
  `//! Krzywa: ${vk.curve}, protokol: ${vk.protocol}. Kodowanie SIMD-0388 big-endian, nieskompresowane.\n` +
  `//! Lokalny trusted setup (setup-variant.sh) — TYLKO DO POMIAROW.\n\n` +
  `/// Liczba sygnalow publicznych obwodu.\npub const N_PUBLIC: usize = ${vk.nPublic};\n\n` +
  rustBytes("VK_ALPHA_G1", g1Bls(vk.vk_alpha_1), "alpha (G1).") + "\n" +
  rustBytes("VK_BETA_G2", g2Bls(vk.vk_beta_2), "beta (G2).") + "\n" +
  rustBytes("VK_GAMMA_G2", g2Bls(vk.vk_gamma_2), "gamma (G2).") + "\n" +
  rustBytes("VK_DELTA_G2", g2Bls(vk.vk_delta_2), "delta (G2).") + "\n" +
  rustArray("VK_IC", vk.IC.map(g1Bls), "IC[0] = staly czlon, IC[i+1] = wspolczynnik dla i-tego sygnalu publicznego.", "N_PUBLIC + 1");

fs.writeFileSync(OUT, rust);
console.log("Zapisano", path.relative(ROOT, OUT));
