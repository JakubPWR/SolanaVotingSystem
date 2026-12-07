/**
 * prove-bench.ts — pomiar generowania i weryfikacji dowodu Groth16 (snarkjs) dla wariantu krzywej.
 *
 * Mierzy osobno trzy fazy, zamiast jednego czasu `fullProve`:
 *   witnessMs — liczenie swiadka (WASM obwodu, arytmetyka ciala skalarow),
 *   proveMs   — dowod Groth16 (MSM na G1/G2 i FFT, tu krzywa ma najwiekszy wplyw),
 *   verifyMs  — weryfikacja off-chain (parowanie).
 *
 * Tryby:
 *   --mode warm  jeden proces: rozgrzewki (odrzucane w podsumowaniu), potem N powtorzen.
 *                Odpowiada wyborcy, ktory ma juz zaladowany prover.
 *   --mode cold  kazde powtorzenie w NOWYM procesie: wlicza inicjalizacje krzywej
 *                (curveInitMs) i daje szczytowe RSS jednego dowodu. Odpowiada pierwszemu glosowi.
 *
 *   --threads multi|single  snarkjs/ffjavascript z workerami albo w jednym watku.
 *   W trybie single ffjavascript NIE trzyma krzywej w pamieci podrecznej, wiec kazdy
 *   proveMs zawiera tez budowe krzywej. Dlatego curveInitMs jest mierzone osobno
 *   i mozna je odjac przy analizie.
 *
 * Uzycie:
 *   npm run bench:prove -- --curve bn254 --mode warm --threads multi --runs 30 --warmup 3 --label "MacBook, zasilacz"
 *
 * Wynik: bench/results/<czas>_<krzywa>_<tryb>_<watki>.jsonl
 *   linia {"type":"meta",...} — srodowisko, wersje, rozmiary artefaktow, liczba constraintow,
 *   linie {"type":"run",...}  — jedno powtorzenie.
 */

import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { execSync, spawnSync } from "child_process";
import { performance } from "perf_hooks";
import * as snarkjs from "snarkjs";
import { getVariant, pointSizes, CurveVariant } from "./curves";
import { buildFixture, CircuitInput } from "./fixture";

const ROOT = path.join(__dirname, "..", "..");

// ------------------------------------------------------------
// Argumenty
// ------------------------------------------------------------

interface Args {
  curve: string;
  mode: "warm" | "cold";
  threads: "multi" | "single";
  runs: number;
  warmup: number;
  out: string;
  label: string;
  child: boolean;
}

function parseArgs(argv: string[]): Args {
  const get = (name: string, def: string) => {
    const i = argv.indexOf(`--${name}`);
    return i >= 0 && argv[i + 1] !== undefined ? argv[i + 1] : def;
  };
  const args: Args = {
    curve: get("curve", "bn254"),
    mode: get("mode", "warm") as Args["mode"],
    threads: get("threads", "multi") as Args["threads"],
    runs: Number(get("runs", "30")),
    warmup: Number(get("warmup", "3")),
    out: get("out", path.join(ROOT, "bench", "results")),
    label: get("label", ""),
    child: argv.includes("--child"),
  };
  if (!["warm", "cold"].includes(args.mode)) throw new Error("--mode: warm albo cold");
  if (!["multi", "single"].includes(args.threads)) throw new Error("--threads: multi albo single");
  if (!(args.runs > 0) || !(args.warmup >= 0)) throw new Error("--runs > 0, --warmup >= 0");
  return args;
}

// ------------------------------------------------------------
// Pojedynczy pomiar
// ------------------------------------------------------------

interface RunResult {
  witnessMs: number;
  proveMs: number;
  verifyMs: number;
  totalMs: number;
  rssMB: number;
  maxRssMB: number;
  curveInitMs?: number;
}

const MB = 1024 * 1024;

/** Szczytowe RSS procesu od jego startu (z workerami, bo to ten sam proces). */
function maxRssMB(): number {
  // resourceUsage().maxRSS jest w kilobajtach (Node normalizuje to takze na macOS)
  return process.resourceUsage().maxRSS / 1024;
}

async function proveOnce(v: CurveVariant, input: CircuitInput, vkey: unknown, singleThread: boolean): Promise<RunResult> {
  const wtns: { type: "mem"; data?: Uint8Array } = { type: "mem" };

  const t0 = performance.now();
  await snarkjs.wtns.calculate(input, v.wasm, wtns);
  const t1 = performance.now();
  const { proof, publicSignals } = await snarkjs.groth16.prove(v.zkey, wtns, undefined, { singleThread });
  const t2 = performance.now();
  const ok = await snarkjs.groth16.verify(vkey, publicSignals, proof);
  const t3 = performance.now();

  if (!ok) throw new Error("Dowod nie przeszedl weryfikacji — pomiar niewazny");

  return {
    witnessMs: t1 - t0,
    proveMs: t2 - t1,
    verifyMs: t3 - t2,
    totalMs: t3 - t0,
    rssMB: process.memoryUsage().rss / MB,
    maxRssMB: maxRssMB(),
  };
}

/** Czas zbudowania krzywej (moduly WASM ffjavascript i, w trybie multi, workery). */
async function timeCurveInit(v: CurveVariant, singleThread: boolean): Promise<number> {
  const t0 = performance.now();
  const curve = await snarkjs.curves.getCurveFromName(v.snarkjsCurve!, { singleThread });
  const t = performance.now() - t0;
  // W trybie single krzywa nie jest buforowana, wiec od razu ja zwalniamy
  if (singleThread) await curve.terminate();
  return t;
}

async function terminateCurves() {
  for (const key of ["curve_bn128", "curve_bls12381"]) {
    const c = (globalThis as any)[key];
    if (c) await c.terminate();
  }
}

// ------------------------------------------------------------
// Metadane
// ------------------------------------------------------------

function sh(cmd: string): string {
  try {
    return execSync(cmd, { cwd: ROOT, stdio: ["ignore", "pipe", "ignore"] }).toString().trim();
  } catch {
    return "";
  }
}

function pkgVersion(name: string): string {
  try {
    return JSON.parse(fs.readFileSync(path.join(ROOT, "node_modules", name, "package.json"), "utf8")).version;
  } catch {
    return "";
  }
}

async function collectMeta(v: CurveVariant, args: Args) {
  const r1cs = await snarkjs.r1cs.info(v.r1cs);
  const size = (f: string) => fs.statSync(f).size;
  const cpus = os.cpus();
  return {
    type: "meta",
    startedAt: new Date().toISOString(),
    label: args.label,
    curve: v.id,
    curveLabel: v.label,
    mode: args.mode,
    threads: args.threads,
    runs: args.runs,
    warmup: args.mode === "warm" ? args.warmup : 0,
    machine: {
      platform: process.platform,
      arch: process.arch,
      osRelease: os.release(),
      cpuModel: cpus[0]?.model ?? "",
      logicalCores: cpus.length,
      totalMemGB: Math.round((os.totalmem() / 1024 ** 3) * 10) / 10,
    },
    versions: {
      node: process.version,
      snarkjs: pkgVersion("snarkjs"),
      ffjavascript: pkgVersion("ffjavascript"),
      circom: sh("circom --version"),
    },
    git: {
      commit: sh("git rev-parse --short HEAD"),
      branch: sh("git rev-parse --abbrev-ref HEAD"),
      dirty: sh("git status --porcelain") !== "",
    },
    circuit: {
      constraints: r1cs.nConstraints,
      wires: r1cs.nVars,
      publicInputs: r1cs.nPubInputs,
      outputs: r1cs.nOutputs,
      privateInputs: r1cs.nPrvInputs,
    },
    artifactBytes: {
      wasm: size(v.wasm),
      zkey: size(v.zkey),
      r1cs: size(v.r1cs),
      vkey: size(v.vkey),
    },
    ...pointSizes(v),
  };
}

// ------------------------------------------------------------
// Tryb dziecka (jeden zimny pomiar w swiezym procesie)
// ------------------------------------------------------------

async function childRun(args: Args) {
  const v = getVariant(args.curve);
  const single = args.threads === "single";
  const input = await buildFixture(v);
  const vkey = JSON.parse(fs.readFileSync(v.vkey, "utf8"));

  const curveInitMs = await timeCurveInit(v, single);
  const r = await proveOnce(v, input, vkey, single);
  await terminateCurves();
  process.stdout.write("BENCH_RESULT " + JSON.stringify({ ...r, curveInitMs }) + "\n");
}

function spawnChild(args: Args): RunResult {
  const tsNode = require.resolve("ts-node/dist/bin.js", { paths: [ROOT] });
  const res = spawnSync(
    process.execPath,
    [
      tsNode, "--transpile-only", "--files", "-P", path.join(ROOT, "tsconfig.json"), __filename,
      "--curve", args.curve, "--threads", args.threads, "--child",
    ],
    { cwd: ROOT, encoding: "utf8", maxBuffer: 16 * MB }
  );
  const line = (res.stdout || "").split("\n").find((l) => l.startsWith("BENCH_RESULT "));
  if (res.status !== 0 || !line) {
    throw new Error(`Proces pomiarowy zakonczyl sie bledem:\n${res.stderr}`);
  }
  return JSON.parse(line.slice("BENCH_RESULT ".length));
}

// ------------------------------------------------------------
// Glowna petla
// ------------------------------------------------------------

const fmt = (x: number) => x.toFixed(1).padStart(8);

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.child) return childRun(args);

  const v = getVariant(args.curve);
  if (!v.snarkjsCurve) {
    throw new Error(`snarkjs nie obsluguje ${v.label}. Uzyj: npm run bench:export-witness -- --curve ${v.id} i npm run bench:ark -- --curve ${v.id}`);
  }
  for (const f of [v.wasm, v.zkey, v.vkey, v.r1cs]) {
    if (!fs.existsSync(f)) throw new Error(`Brak pliku ${f}. Uruchom najpierw setup: bash circuits/setup-circuit.sh (bn254) albo bash circuits/setup-variant.sh ${v.id}`);
  }

  fs.mkdirSync(args.out, { recursive: true });
  const stamp = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
  const outFile = path.join(args.out, `${stamp}_${v.id}_${args.mode}_${args.threads}.jsonl`);
  const write = (obj: object) => fs.appendFileSync(outFile, JSON.stringify(obj) + "\n");

  // Inicjalizacje krzywej trzeba zmierzyc PRZED collectMeta: odczyt .r1cs tez buduje
  // krzywa i zostawia ja w pamieci podrecznej (wtedy pomiar dalby ~0 ms).
  const single = args.threads === "single";
  const warmCurveInitMs = args.mode === "warm" ? await timeCurveInit(v, single) : undefined;

  const meta = await collectMeta(v, args);
  write(meta);
  console.log(
    `${v.label} | tryb ${args.mode} | watki ${args.threads} | ${meta.circuit.constraints} constraintow | ` +
      `${meta.machine.cpuModel} (${meta.machine.logicalCores} rdzeni)`
  );
  console.log(`Wyniki: ${path.relative(ROOT, outFile)}\n`);
  console.log("   run   witness     prove    verify     total   maxRSS[MB]" + (args.mode === "cold" ? "  curveInit" : ""));

  const report = (run: number, warmup: boolean, r: RunResult) => {
    write({ type: "run", curve: v.id, mode: args.mode, threads: args.threads, run, warmup, ...r });
    console.log(
      `${String(warmup ? `w${run}` : run).padStart(6)}${fmt(r.witnessMs)}  ${fmt(r.proveMs)}  ${fmt(r.verifyMs)}  ` +
        `${fmt(r.totalMs)}  ${fmt(r.maxRssMB)}` + (r.curveInitMs !== undefined ? `  ${fmt(r.curveInitMs)}` : "")
    );
  };

  if (args.mode === "cold") {
    for (let i = 1; i <= args.runs; i++) report(i, false, spawnChild(args));
  } else {
    const input = await buildFixture(v);
    const vkey = JSON.parse(fs.readFileSync(v.vkey, "utf8"));
    const curveInitMs = warmCurveInitMs!;
    write({ type: "curveInit", curve: v.id, threads: args.threads, curveInitMs });
    console.log(`  inicjalizacja krzywej: ${curveInitMs.toFixed(1)} ms`);

    for (let i = 1; i <= args.warmup; i++) report(i, true, await proveOnce(v, input, vkey, single));
    for (let i = 1; i <= args.runs; i++) report(i, false, await proveOnce(v, input, vkey, single));
  }

  // Workery krzywej (takze tej zbudowanej przy odczycie .r1cs) trzymalyby proces przy zyciu
  await terminateCurves();

  console.log(`\nGotowe. Podsumowanie: npm run bench:aggregate`);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
