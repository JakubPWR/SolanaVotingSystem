/**
 * bls-spike.ts — klient testu wykonalnosci (krok 3a): wola 4 instrukcje programu
 * research/bls-spike na lokalnym walidatorze Agave 4.x i zbiera CU z logow.
 *
 * Walidator (Agave 4.x, osobno od CLI 1.18 uzywanego do budowania):
 *   <agave-4>/bin/solana-test-validator --reset --ledger /tmp/bls-spike-ledger \
 *     --bpf-program F284Z4mnsqB7CAcZBXG7HSpSXKhPnwJP3SzbQCTL1kk7 target/deploy/bls_spike.so
 *
 * Uzycie: npm run bench:bls-spike   (opcjonalnie RPC_URL, PROGRAM_ID)
 * Wynik:  konsola + bench/results/<czas>_bls-spike.json
 */

import * as fs from "fs";
import * as path from "path";
import {
  ComputeBudgetProgram, Connection, Keypair, LAMPORTS_PER_SOL, PublicKey,
  Transaction, TransactionInstruction,
} from "@solana/web3.js";

const ROOT = path.join(__dirname, "..", "..");
const RPC_URL = process.env.RPC_URL ?? "http://127.0.0.1:8899";
const PROGRAM_ID = new PublicKey(process.env.PROGRAM_ID ?? "F284Z4mnsqB7CAcZBXG7HSpSXKhPnwJP3SzbQCTL1kk7");
const CU_LIMIT = 1_400_000;

const CASES = [
  { ix: 0, name: "parowanie 2 par (sanity)", expectOk: true },
  { ix: 1, name: "MUL/ADD na G1 (sanity)", expectOk: true },
  { ix: 2, name: "weryfikacja Groth16 (wazny dowod)", expectOk: true },
  { ix: 3, name: "weryfikacja Groth16 (zepsute wejscie)", expectOk: false },
];

/** Z logow: pary (etap, pozostale CU) -> koszt kazdego odcinka miedzy kolejnymi etapami. */
function stages(logs: string[]) {
  const points: { name: string; remaining: number }[] = [];
  let pending = "";
  for (const l of logs) {
    const s = l.match(/Program log: etap: (.*)$/);
    if (s) pending = s[1];
    const c = l.match(/Program consumption: (\d+) units remaining/);
    if (c && pending) {
      points.push({ name: pending, remaining: Number(c[1]) });
      pending = "";
    }
  }
  return points.slice(1).map((p, i) => ({
    from: points[i].name,
    to: p.name,
    cu: points[i].remaining - p.remaining,
  }));
}

async function main() {
  const conn = new Connection(RPC_URL, "confirmed");
  const version = await conn.getVersion().catch(() => {
    throw new Error(`Brak walidatora pod ${RPC_URL}. Uruchom solana-test-validator z Agave 4.x.`);
  });
  console.log(`Walidator: ${JSON.stringify(version)}`);

  const info = await conn.getAccountInfo(PROGRAM_ID);
  if (!info?.executable) throw new Error(`Program ${PROGRAM_ID.toBase58()} nie jest zaladowany (--bpf-program).`);

  const payer = Keypair.generate();
  await conn.confirmTransaction(await conn.requestAirdrop(payer.publicKey, LAMPORTS_PER_SOL), "confirmed");

  const results: any[] = [];
  for (const c of CASES) {
    const tx = new Transaction().add(
      ComputeBudgetProgram.setComputeUnitLimit({ units: CU_LIMIT }),
      new TransactionInstruction({ programId: PROGRAM_ID, keys: [], data: Buffer.from([c.ix]) })
    );
    tx.feePayer = payer.publicKey;
    tx.recentBlockhash = (await conn.getLatestBlockhash()).blockhash;
    tx.sign(payer);

    const sim = await conn.simulateTransaction(tx);
    const logs = sim.value.logs ?? [];
    const ok = sim.value.err === null;
    const pass = ok === c.expectOk;
    results.push({ ...c, ok, pass, unitsConsumed: sim.value.unitsConsumed, err: sim.value.err, stages: stages(logs), logs });

    console.log(`\n[${pass ? "OK " : "ZLE"}] ix ${c.ix}: ${c.name}`);
    console.log(`  wynik: ${ok ? "sukces" : "blad " + JSON.stringify(sim.value.err)}, CU calej transakcji: ${sim.value.unitsConsumed}`);
    for (const s of stages(logs)) console.log(`  ${String(s.cu).padStart(8)} CU  ${s.from} -> ${s.to}`);
    for (const l of logs.filter((l) => /Program log: (OK|dowod|sol_curve|MUL|ADD|e\()/.test(l))) console.log("  " + l);
    if (!ok && c.expectOk) for (const l of logs) console.log("    | " + l);
  }

  const outDir = path.join(ROOT, "bench", "results");
  fs.mkdirSync(outDir, { recursive: true });
  const stamp = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
  const out = path.join(outDir, `${stamp}_bls-spike.json`);
  fs.writeFileSync(out, JSON.stringify({ rpc: RPC_URL, validator: version, programId: PROGRAM_ID.toBase58(), results }, null, 2));
  console.log(`\nZapisano ${path.relative(ROOT, out)}`);

  const allPass = results.every((r) => r.pass);
  console.log(allPass ? "\nTEST WYKONALNOSCI: SUKCES" : "\nTEST WYKONALNOSCI: NIEUDANY (szczegoly wyzej)");
  process.exit(allPass ? 0 : 1);
}

main().catch((e) => {
  console.error(e.message ?? e);
  process.exit(1);
});
