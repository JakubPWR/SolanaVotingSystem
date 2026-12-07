/**
 * bls12377-onchain.ts — klient kroku 4b: weryfikacja BLS12-377 w czystym kodzie programu.
 *
 * Wola instrukcje programu research/bls12377-onchain na walidatorze Agave 4.x (limit 1,4 mln CU,
 * sterta 256 KB) i zbiera CU z logow. Jesli pelna weryfikacja (ix 0) nie miesci sie w limicie,
 * szacuje jej koszt dwiema metodami:
 *   A) skladowe: vk_x (zmierzone w ix 0) + petla Millera 1 pary (ix 6) * czas(4 pary)/czas(1 pary)
 *      natywnie + potegowanie koncowe (ix 7),
 *   B) proporcja: CU(operacja on-chain) * czas(weryfikacja)/czas(operacja) natywnie, dla kilku
 *      operacji (Fq mul, Fq12 mul, Fq12 square, G1 add/double) — rozrzut pokazuje niepewnosc.
 * Czasy natywne pochodza z ark-bench --micro (bench/results/bls12377-micro.json).
 *
 * Walidator:
 *   ~/agave-4.4.0/solana-release/bin/solana-test-validator --reset --ledger /tmp/bls12377-ledger \
 *     --bpf-program FC761xnNZMxcaKQkqZjmjVrw6nC3GTyS9fgfkW6G2mhL target/deploy-bench/bls12377/bls12377_onchain.so
 *
 * Uzycie: npm run bench:bls12377-onchain
 * Wynik:  konsola + bench/results/<czas>_bls12377-onchain.json
 */

import * as fs from "fs";
import * as path from "path";
import {
  ComputeBudgetProgram, Connection, Keypair, LAMPORTS_PER_SOL, PublicKey, Transaction, TransactionInstruction,
} from "@solana/web3.js";

const ROOT = path.join(__dirname, "..", "..");
const RPC_URL = process.env.RPC_URL ?? "http://127.0.0.1:8899";
const PROGRAM_ID = new PublicKey(process.env.PROGRAM_ID ?? "FC761xnNZMxcaKQkqZjmjVrw6nC3GTyS9fgfkW6G2mhL");
const CU_LIMIT = 1_400_000;
const HEAP = 256 * 1024;
const MICRO = path.join(ROOT, "bench", "results", "bls12377-micro.json");

const CASES = [
  { ix: 0, name: "pelna weryfikacja (4 pary)" },
  { ix: 1, name: "Fq mul", per: "fq_mul" },
  { ix: 2, name: "Fq12 mul", per: "fq12_mul" },
  { ix: 3, name: "Fq12 square", per: "fq12_square" },
  { ix: 4, name: "G1 double + add", per: "g1" },
  { ix: 5, name: "Fq inverse", per: "fq_inverse" },
  { ix: 6, name: "petla Millera, 1 para" },
  { ix: 7, name: "potegowanie koncowe" },
  { ix: 8, name: "walidacja punktow dowodu" },
];

/** Lista (etap, pozostale CU) z logow. */
function checkpoints(logs: string[]) {
  const out: { name: string; remaining: number }[] = [];
  let pending = "";
  for (const l of logs) {
    const s = l.match(/Program log: etap: (.*)$/);
    if (s) { pending = s[1]; continue; }
    const c = l.match(/Program consumption: (\d+) units remaining/);
    if (c && pending) { out.push({ name: pending, remaining: Number(c[1]) }); pending = ""; }
  }
  return out;
}

const seg = (cp: { name: string; remaining: number }[], from: string, to: string) => {
  const a = cp.find((x) => x.name === from), b = cp.find((x) => x.name === to);
  return a && b ? a.remaining - b.remaining : undefined;
};
const opsOf = (logs: string[]) => Number((logs.find((l) => /Program log: ops: \d+/.test(l)) ?? "").match(/ops: (\d+)/)?.[1] ?? NaN);

async function main() {
  const conn = new Connection(RPC_URL, "confirmed");
  const version = await conn.getVersion().catch(() => { throw new Error(`Brak walidatora pod ${RPC_URL}`); });
  const info = await conn.getAccountInfo(PROGRAM_ID);
  if (!info?.executable) throw new Error(`Program ${PROGRAM_ID.toBase58()} nie jest zaladowany (--bpf-program).`);
  console.log(`Walidator: ${JSON.stringify(version)}\n`);

  const payer = Keypair.generate();
  await conn.confirmTransaction(await conn.requestAirdrop(payer.publicKey, LAMPORTS_PER_SOL), "confirmed");

  const results: Record<number, any> = {};
  for (const c of CASES) {
    const tx = new Transaction().add(
      ComputeBudgetProgram.setComputeUnitLimit({ units: CU_LIMIT }),
      ComputeBudgetProgram.requestHeapFrame({ bytes: HEAP }),
      new TransactionInstruction({ programId: PROGRAM_ID, keys: [], data: Buffer.from([c.ix]) })
    );
    tx.feePayer = payer.publicKey;
    tx.recentBlockhash = (await conn.getLatestBlockhash()).blockhash;
    tx.sign(payer);
    const sim = await conn.simulateTransaction(tx);
    const logs = sim.value.logs ?? [];
    const cp = checkpoints(logs);
    const exceeded = logs.some((l) => /exceeded CUs meter|Computational budget exceeded/.test(l));
    const oom = logs.some((l) => /memory allocation failed|out of memory/i.test(l));
    const stack = logs.some((l) => /Access violation in stack frame/.test(l));
    results[c.ix] = { ...c, ok: sim.value.err === null, err: sim.value.err, exceeded, oom, stackViolation: stack, unitsConsumed: sim.value.unitsConsumed, checkpoints: cp, logs };

    console.log(`[ix ${c.ix}] ${c.name}: ${sim.value.err === null ? "sukces" : "BLAD " + JSON.stringify(sim.value.err)}` +
      `${exceeded ? " (przekroczony limit CU)" : ""}${oom ? " (brak pamieci)" : ""}${stack ? " (przekroczony stos 4 KB)" : ""}, CU: ${sim.value.unitsConsumed}`);
    for (let i = 1; i < cp.length; i++) {
      console.log(`    ${String(cp[i - 1].remaining - cp[i].remaining).padStart(9)} CU  ${cp[i - 1].name} -> ${cp[i].name}`);
    }
    if (cp.length) console.log(`    ostatni osiagniety etap: "${cp[cp.length - 1].name}"`);
    if (sim.value.err !== null && !exceeded) logs.slice(-6).forEach((l) => console.log("    | " + l));
  }

  // --- CU na operacje ---
  const r = results;
  const perOp: Record<string, number | undefined> = {
    fqMul: (seg(r[1].checkpoints, "fq_mul start", "fq_mul koniec") ?? NaN) / opsOf(r[1].logs),
    fq12Mul: (seg(r[2].checkpoints, "fq12_mul start", "fq12_mul koniec") ?? NaN) / opsOf(r[2].logs),
    fq12Square: (seg(r[3].checkpoints, "fq12_square start", "fq12_square koniec") ?? NaN) / opsOf(r[3].logs),
    g1Double: (seg(r[4].checkpoints, "g1_double start", "g1_double koniec / g1_add start") ?? NaN) / opsOf(r[4].logs),
    g1Add: (seg(r[4].checkpoints, "g1_double koniec / g1_add start", "g1_add koniec") ?? NaN) / opsOf(r[4].logs),
    fqInverse: (seg(r[5].checkpoints, "fq_inverse start", "fq_inverse koniec") ?? NaN) / opsOf(r[5].logs),
    miller1: seg(r[6].checkpoints, "miller_1 start", "miller_1 koniec"),
    finalExp: seg(r[7].checkpoints, "final_exp start", "final_exp koniec"),
    vkX: seg(r[0].checkpoints, "po deserializacji (bez walidacji)", "po vk_x"),
    miller4: seg(r[0].checkpoints, "po vk_x", "po petli Millera (4 pary)"),
    validate: seg(r[8].checkpoints, "walidacja start", "walidacja: C (G1) koniec"),
  };
  console.log("\nCU na operacje (on-chain):");
  for (const [k, v] of Object.entries(perOp)) console.log(`  ${k.padEnd(11)} ${v === undefined || Number.isNaN(v) ? "-" : Math.round(v)}`);

  // --- Szacunki ---
  const estimates: Record<string, number> = {};
  const fullCu = r[0].ok ? seg(r[0].checkpoints, "start", "po potegowaniu koncowym") : undefined;
  if (fs.existsSync(MICRO)) {
    const m = JSON.parse(fs.readFileSync(MICRO, "utf8"));
    // Potegowanie koncowe: zmierzone albo (gdy nie dziala na SBF) z proporcji do Fq12 mul / square
    const feFromMul = perOp.fq12Mul !== undefined && !Number.isNaN(perOp.fq12Mul) ? perOp.fq12Mul * (m.finalExpNs / m.fq12MulNs) : undefined;
    const feFromSq = perOp.fq12Square !== undefined && !Number.isNaN(perOp.fq12Square) ? perOp.fq12Square * (m.finalExpNs / m.fq12SquareNs) : undefined;
    const feEst = [feFromMul, feFromSq].filter((x): x is number => x !== undefined);
    const finalExp = perOp.finalExp ?? (feEst.length ? feEst.reduce((a, b) => a + b, 0) / feEst.length : undefined);
    if (perOp.finalExp === undefined && finalExp !== undefined) {
      estimates.finalExp_szacunek = finalExp;
    }
    const miller4 = perOp.miller4 ?? (perOp.miller1 !== undefined ? perOp.miller1 * (m.millerLoop4Ns / m.millerLoop1Ns) : undefined);
    if (perOp.vkX !== undefined && miller4 !== undefined && finalExp !== undefined) {
      estimates.A_skladowe = perOp.vkX + miller4 + finalExp;
    }
    const ratio = (cu: number | undefined, ns: number) => (cu !== undefined && !Number.isNaN(cu) ? cu * (m.verifyNs / ns) : undefined);
    const B = {
      B_fqMul: ratio(perOp.fqMul, m.fqMulNs),
      B_fq12Mul: ratio(perOp.fq12Mul, m.fq12MulNs),
      B_fq12Square: ratio(perOp.fq12Square, m.fq12SquareNs),
      B_g1Add: ratio(perOp.g1Add, m.g1AddNs),
      B_g1Double: ratio(perOp.g1Double, m.g1DoubleNs),
    };
    for (const [k, v] of Object.entries(B)) if (v !== undefined) estimates[k] = v;
  } else {
    console.log(`\nBrak ${path.relative(ROOT, MICRO)} — uruchom npm run bench:gen-bls12377-onchain (szacunki pominiete).`);
  }

  console.log("\nKoszt weryfikacji BLS12-377 bez syscalli:");
  if (fullCu !== undefined) console.log(`  ZMIERZONY: ${fullCu} CU (${(fullCu / CU_LIMIT).toFixed(2)} x limit 1,4 mln)`);
  for (const [k, v] of Object.entries(estimates)) {
    console.log(`  szacunek ${k.padEnd(14)} ${Math.round(v).toLocaleString("pl-PL").padStart(14)} CU  = ${(v / CU_LIMIT).toFixed(1)} x limit`);
  }

  const outDir = path.join(ROOT, "bench", "results");
  const stamp = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
  const out = path.join(outDir, `${stamp}_bls12377-onchain.json`);
  fs.writeFileSync(out, JSON.stringify({ rpc: RPC_URL, validator: version, programId: PROGRAM_ID.toBase58(), cuLimit: CU_LIMIT, heapBytes: HEAP, perOp, fullCu, estimates, results }, null, 2));
  console.log(`\nZapisano ${path.relative(ROOT, out)}`);
}

main().catch((e) => {
  console.error(e.message ?? e);
  process.exit(1);
});
