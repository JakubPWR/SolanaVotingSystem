/**
 * export-witness.ts — swiadek (.wtns) dla research/ark-bench (krok 4a).
 *
 * Liczy swiadka stalego wejscia (fixture.ts) przez snarkjs `wtns.calculate`. Ta funkcja
 * dziala dla kazdego ciala (bierze je z .wasm obwodu), wiec takze dla BLS12-377, ktorego
 * snarkjs nie obsluguje przy dowodzeniu. Przy okazji mierzy czas liczenia swiadka
 * (tak samo jak prove-bench.ts dla pozostalych krzywych) i zapisuje go do JSONL.
 *
 * Uzycie:
 *   npm run bench:export-witness -- --curve bls12377 [--runs 30 --warmup 3 --label "..."]
 * Wynik:
 *   circuits/build-<krzywa>/bench.wtns  (BN254: circuits/build/bench.wtns)
 *   bench/results/<czas>_<krzywa>_witness.jsonl
 */

import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { performance } from "perf_hooks";
import * as snarkjs from "snarkjs";
import { getVariant } from "./curves";
import { buildFixture } from "./fixture";

const ROOT = path.join(__dirname, "..", "..");

function arg(name: string, def: string): string {
  const i = process.argv.indexOf(`--${name}`);
  return i >= 0 && process.argv[i + 1] !== undefined ? process.argv[i + 1] : def;
}

async function main() {
  const v = getVariant(arg("curve", "bls12377"));
  const runs = Number(arg("runs", "30"));
  const warmup = Number(arg("warmup", "3"));
  const label = arg("label", "");
  for (const f of [v.wasm, v.r1cs]) {
    if (!fs.existsSync(f)) throw new Error(`Brak ${f}. Uruchom: bash circuits/setup-variant.sh ${v.id}`);
  }

  const input = await buildFixture(v);
  const wtnsFile = path.join(v.dir, "bench.wtns");

  // Zapis pliku (z prawdziwym swiadkiem dla ark-bench)
  await snarkjs.wtns.calculate(input, v.wasm, wtnsFile);
  // Kontrola: swiadek spelnia constrainty obwodu. snarkjs.wtns.check potrzebuje krzywej
  // znanej snarkjs; dla BLS12-377 te sama kontrole robi ark-bench (is_satisfied) przed pomiarem.
  // Niezgodny korzen drzewa i tak zatrzymalby wtns.calculate (asercje === w obwodzie).
  if (v.snarkjsCurve) {
    const ok = await snarkjs.wtns.check(v.r1cs, wtnsFile);
    if (!ok) throw new Error("Swiadek nie spelnia constraintow obwodu");
  }
  console.log(`Swiadek ${v.label}: ${path.relative(ROOT, wtnsFile)}` + (v.snarkjsCurve ? " (zgodny z .r1cs)" : " (kontrola constraintow w ark-bench)"));

  // Pomiar czasu (w pamieci, jak w prove-bench.ts)
  const outDir = path.join(ROOT, "bench", "results");
  fs.mkdirSync(outDir, { recursive: true });
  const stamp = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
  const outFile = path.join(outDir, `${stamp}_${v.id}_witness.jsonl`);
  const write = (o: object) => fs.appendFileSync(outFile, JSON.stringify(o) + "\n");
  write({
    type: "meta", startedAt: new Date().toISOString(), label, curve: v.id, curveLabel: v.label,
    mode: "witness", threads: "-", runs, warmup,
    machine: { platform: process.platform, arch: process.arch, cpuModel: os.cpus()[0]?.model ?? "", logicalCores: os.cpus().length },
  });
  const times: number[] = [];
  for (let i = 1; i <= warmup + runs; i++) {
    const t0 = performance.now();
    await snarkjs.wtns.calculate(input, v.wasm, { type: "mem" });
    const ms = performance.now() - t0;
    const isWarm = i <= warmup;
    write({ type: "run", curve: v.id, mode: "witness", threads: "-", run: isWarm ? i : i - warmup, warmup: isWarm, witnessMs: ms });
    if (!isWarm) times.push(ms);
  }
  times.sort((a, b) => a - b);
  console.log(`Czas swiadka: mediana ${times[Math.floor(times.length / 2)].toFixed(1)} ms z ${runs} powtorzen -> ${path.relative(ROOT, outFile)}`);

  for (const key of ["curve_bn128", "curve_bls12381"]) {
    const c = (globalThis as any)[key];
    if (c) await c.terminate();
  }
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
