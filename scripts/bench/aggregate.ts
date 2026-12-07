/**
 * aggregate.ts — podsumowanie wynikow z bench/results/*.jsonl do CSV.
 *
 * Grupuje powtorzenia po (krzywa, tryb, watki, procesor, etykieta), pomija rozgrzewki
 * i liczy dla kazdej metryki: n, mediane, p95, kwartyle Q1/Q3, IQR, min, max, srednia, odch. std.
 *
 * Uzycie:
 *   npm run bench:aggregate                      # wszystkie pliki z bench/results
 *   npm run bench:aggregate -- plik1.jsonl ...   # wybrane pliki
 *
 * Wynik: summary.csv w katalogu plikow wejsciowych (domyslnie bench/results) (format "dlugi": jeden wiersz = grupa x metryka,
 * wygodny do tabeli przestawnej w Excelu i wykresow do pracy).
 */

import * as fs from "fs";
import * as path from "path";

const ROOT = path.join(__dirname, "..", "..");
const RESULTS = path.join(ROOT, "bench", "results");
const METRICS = [
  "witnessMs", "proveMs", "verifyMs", "totalMs", "curveInitMs", "maxRssMB", "setupMs",
  // on-chain (onchain-bench.ts)
  "cuTx", "cuVerify", "cuVkX", "cuPrep", "cuPairing", "cuHandler", "cuHandlerOutsideVerify", "txBytes", "feeLamports",
] as const;
const OFFCHAIN = ["witnessMs", "proveMs", "verifyMs", "totalMs", "maxRssMB", "setupMs"];
const ONCHAIN = ["cuTx", "cuVerify", "cuVkX", "cuPairing", "cuPrep", "cuHandlerOutsideVerify", "txBytes"];

/** Kwantyl z interpolacja liniowa (metoda 7, jak domyslnie w R i Excelu PERCENTILE.INC). */
function quantile(sorted: number[], q: number): number {
  const pos = (sorted.length - 1) * q;
  const lo = Math.floor(pos);
  const hi = Math.ceil(pos);
  return sorted[lo] + (sorted[hi] - sorted[lo]) * (pos - lo);
}

function stats(values: number[]) {
  const s = [...values].sort((a, b) => a - b);
  const n = s.length;
  const mean = s.reduce((a, b) => a + b, 0) / n;
  const std = n > 1 ? Math.sqrt(s.reduce((a, b) => a + (b - mean) ** 2, 0) / (n - 1)) : 0;
  const q1 = quantile(s, 0.25);
  const q3 = quantile(s, 0.75);
  return { n, median: quantile(s, 0.5), p95: quantile(s, 0.95), q1, q3, iqr: q3 - q1, min: s[0], max: s[n - 1], mean, std };
}

function main() {
  const files = process.argv.slice(2).length
    ? process.argv.slice(2)
    : !fs.existsSync(RESULTS)
    ? []
    : fs.readdirSync(RESULTS).filter((f) => f.endsWith(".jsonl")).map((f) => path.join(RESULTS, f));
  if (!files.length) throw new Error(`Brak plikow .jsonl w ${RESULTS}. Uruchom najpierw: npm run bench:prove`);

  const groups = new Map<string, { key: Record<string, string>; rows: Record<string, number>[] }>();

  for (const file of files) {
    let meta: any = null;
    let curveInit: number | undefined;
    for (const line of fs.readFileSync(file, "utf8").split("\n").filter(Boolean)) {
      const rec = JSON.parse(line);
      if (rec.type === "meta") meta = rec;
      if (rec.type === "curveInit") curveInit = rec.curveInitMs;
      if (rec.type !== "run" || rec.warmup) continue;
      const key = {
        curve: rec.curve,
        mode: rec.mode,
        threads: rec.threads,
        cpu: meta?.machine?.cpuModel ?? "",
        label: meta?.label ?? "",
      };
      const id = JSON.stringify(key);
      if (!groups.has(id)) groups.set(id, { key, rows: [] });
      // W trybie warm inicjalizacja krzywej jest mierzona raz na proces
      groups.get(id)!.rows.push({ ...rec, curveInitMs: rec.curveInitMs ?? curveInit });
    }
  }

  const header = ["curve", "mode", "threads", "cpu", "label", "metric", "n", "median", "p95", "q1", "q3", "iqr", "min", "max", "mean", "std"];
  const csv = [header.join(",")];
  const esc = (s: string) => (/[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s);

  const tables: Record<string, string[]> = { off: [], on: [] };
  for (const { key, rows } of groups.values()) {
    const medians: Record<string, number> = {};
    for (const m of METRICS) {
      const vals = rows.map((r) => r[m]).filter((x): x is number => typeof x === "number");
      if (!vals.length) continue;
      const st = stats(vals);
      medians[m] = st.median;
      csv.push(
        [key.curve, key.mode, key.threads, key.cpu, key.label, m]
          .map(esc)
          .concat([st.n, st.median, st.p95, st.q1, st.q3, st.iqr, st.min, st.max, st.mean, st.std].map((x) => x.toFixed(3)))
          .join(",")
      );
    }
    const onchain = key.mode === "onchain";
    const cols = onchain ? ONCHAIN : OFFCHAIN;
    const f = (m: string) => (medians[m] === undefined ? "-" : medians[m].toFixed(onchain ? 0 : 1)).padStart(onchain ? 9 : 8);
    tables[onchain ? "on" : "off"].push(
      `${key.curve.padEnd(8)} ${key.mode.padEnd(9)} ${key.threads.padEnd(6)} ${String(rows.length).padStart(4)}` +
        cols.map(f).join("") + `   ${key.label}`
    );
  }
  if (tables.off.length) {
    console.log("krzywa   tryb      watki    n witness   prove  verify   total  maxRSS[MB]   setup   (mediany, ms)");
    tables.off.forEach((l) => console.log(l));
  }
  if (tables.on.length) {
    console.log("\nkrzywa   tryb      watki    n    CU tx   weryf.     vk_x parowanie   bufory  reszta     tx[B]   (mediany, CU)");
    tables.on.forEach((l) => console.log(l));
  }

  // summary.csv laduje obok plikow wejsciowych (domyslnie bench/results)
  const outDir = path.dirname(files[0]);
  fs.mkdirSync(outDir, { recursive: true });
  const out = path.join(outDir, "summary.csv");
  fs.writeFileSync(out, csv.join("\n") + "\n");
  console.log(`\nZapisano ${out}`);
}

main();
