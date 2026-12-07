/**
 * onchain-bench.ts — koszt cast_vote na lancuchu dla wariantu krzywej (krok 3b).
 *
 * Na lokalnym walidatorze Agave 4.x z zaladowanym buildem voting-zk z feature `bench-cu`
 * (BN254: domyslny, BLS12-381: `curve-bls12-381`) skrypt:
 *   1. zaklada --polls glosowan po 8 wyborcow (initialize_poll),
 *   2. dla kazdego wyborcy liczy prawdziwy dowod z vote_id tego glosowania i wysyla cast_vote,
 *   3. z potwierdzonej transakcji zapisuje: CU calej transakcji, CU etapow weryfikacji
 *      (z logow `etap: ...`), rozmiar transakcji w bajtach i oplate.
 *
 * Instrukcje koduje recznie (dyskryminator Anchora + Borsh), bez IDL — dzieki temu ten sam
 * klient obsluguje oba warianty programu (dowod 256 B albo 384 B).
 *
 * Uzycie:
 *   npm run bench:onchain -- --curve bn254 --polls 4 --label "MacBook, Agave 4.4.0"
 * Wynik: bench/results/<czas>_<krzywa>_onchain.jsonl
 */

import * as crypto from "crypto";
import * as fs from "fs";
import * as path from "path";
import { execSync } from "child_process";
import * as snarkjs from "snarkjs";
import {
  ComputeBudgetProgram, Connection, Keypair, LAMPORTS_PER_SOL, PublicKey, SystemProgram,
  Transaction, TransactionInstruction, sendAndConfirmTransaction,
} from "@solana/web3.js";
import { getVariant, CurveVariant } from "./curves";
import { deterministicField, hasherFor } from "./fixture";
import { serializeGroth16ProofBls } from "./bls-encoding";
import { MerkleTree } from "../merkle-tree";
import { TREE_LEVELS } from "../circuit-params";
import { serializeGroth16Proof, hexToBytes32 } from "../proof-format";
import { pollAddress, pollIdSeed } from "../poll-address";
import { voteIdFromPoll } from "../vote-id";

const ROOT = path.join(__dirname, "..", "..");
const VOTERS_PER_POLL = 8;
const CU_LIMIT = 1_400_000;

// ------------------------------------------------------------
// Argumenty
// ------------------------------------------------------------

function arg(name: string, def: string): string {
  const i = process.argv.indexOf(`--${name}`);
  return i >= 0 && process.argv[i + 1] !== undefined ? process.argv[i + 1] : def;
}

const CURVE = arg("curve", "bn254");
const POLLS = Number(arg("polls", "4"));
const LABEL = arg("label", "");
const RPC_URL = arg("rpc", process.env.RPC_URL ?? "http://127.0.0.1:8899");
const PROGRAM_ID = new PublicKey(arg("program", "77a9TuzmmD3LcGZejz6YZ2N3SEskn7z97dHUcWvZjhk6"));
const OUT_DIR = arg("out", path.join(ROOT, "bench", "results"));

// ------------------------------------------------------------
// Kodowanie instrukcji Anchora (bez IDL)
// ------------------------------------------------------------

/** Dyskryminator instrukcji Anchora: pierwsze 8 B sha256("global:<nazwa>"). */
const disc = (name: string) => crypto.createHash("sha256").update(`global:${name}`).digest().subarray(0, 8);

const u64 = (x: bigint) => { const b = Buffer.alloc(8); b.writeBigUInt64LE(x); return b; };
const i64 = (x: bigint) => { const b = Buffer.alloc(8); b.writeBigInt64LE(x); return b; };

function initializePollIx(authority: PublicKey, poll: PublicKey, pollId: bigint, root: Uint8Array,
                          deposit: bigint, votingEndsAt: bigint, revealEndsAt: bigint): TransactionInstruction {
  return new TransactionInstruction({
    programId: PROGRAM_ID,
    keys: [
      { pubkey: authority, isSigner: true, isWritable: true },
      { pubkey: poll, isSigner: false, isWritable: true },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
    ],
    data: Buffer.concat([
      disc("initialize_poll"), u64(pollId), Buffer.from(root), u64(deposit),
      i64(votingEndsAt), i64(revealEndsAt), Buffer.from([1]), // manual_close = true
    ]),
  });
}

function castVoteIx(payer: PublicKey, poll: PublicKey, nullifierAcc: PublicKey, proof: Uint8Array,
                    nullifier: Uint8Array, root: Uint8Array, commitment: Uint8Array): TransactionInstruction {
  return new TransactionInstruction({
    programId: PROGRAM_ID,
    keys: [
      { pubkey: payer, isSigner: true, isWritable: true },
      { pubkey: poll, isSigner: false, isWritable: true },
      { pubkey: nullifierAcc, isSigner: false, isWritable: true },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
    ],
    data: Buffer.concat([disc("cast_vote"), Buffer.from(proof), Buffer.from(nullifier), Buffer.from(root), Buffer.from(commitment)]),
  });
}

// ------------------------------------------------------------
// Logi CU
// ------------------------------------------------------------

/** "etap: X" -> pozostale CU zaraz po nim. */
function checkpoints(logs: string[]): Map<string, number> {
  const out = new Map<string, number>();
  let pending = "";
  for (const l of logs) {
    const s = l.match(/^Program log: etap: (.*)$/);
    if (s) { pending = s[1]; continue; }
    const c = l.match(/Program consumption: (\d+) units remaining/);
    if (c && pending) { out.set(pending, Number(c[1])); pending = ""; }
  }
  return out;
}

function stageCosts(cp: Map<string, number>) {
  const d = (a: string, b: string) => (cp.has(a) && cp.has(b) ? cp.get(a)! - cp.get(b)! : undefined);
  const handler = d("cast_vote start", "cast_vote koniec");
  const verify = d("weryfikacja start", "po parowaniu");
  return {
    cuVkX: d("weryfikacja start", "po vk_x"),
    cuPrep: d("po vk_x", "przed parowaniem"),
    cuPairing: d("przed parowaniem", "po parowaniu"),
    cuVerify: verify,
    cuHandler: handler,
    cuHandlerOutsideVerify: handler !== undefined && verify !== undefined ? handler - verify : undefined,
  };
}

// ------------------------------------------------------------
// Glowna petla
// ------------------------------------------------------------

function serializeProof(v: CurveVariant, proof: any): Uint8Array {
  return v.id === "bn254" ? serializeGroth16Proof(proof) : serializeGroth16ProofBls(proof);
}

function sh(cmd: string): string {
  try { return execSync(cmd, { cwd: ROOT, stdio: ["ignore", "pipe", "ignore"] }).toString().trim(); } catch { return ""; }
}

async function main() {
  const v = getVariant(CURVE);
  const conn = new Connection(RPC_URL, "confirmed");
  const validator = await conn.getVersion().catch(() => {
    throw new Error(`Brak walidatora pod ${RPC_URL}`);
  });
  const prog = await conn.getAccountInfo(PROGRAM_ID);
  if (!prog?.executable) throw new Error(`Program ${PROGRAM_ID.toBase58()} nie jest zaladowany (--bpf-program).`);

  const payer = Keypair.generate();
  await conn.confirmTransaction(await conn.requestAirdrop(payer.publicKey, 10 * LAMPORTS_PER_SOL), "confirmed");

  const hash = await hasherFor(v);
  const privKeys = Array.from({ length: VOTERS_PER_POLL }, (_, i) => deterministicField(`anonvote-bench/voter/${i}`));
  const tree = MerkleTree.fromLeaves(TREE_LEVELS, hash, privKeys.map((k) => hash([k])));
  const root = tree.getRoot();
  const rootBytes = hexToBytes32(root);

  fs.mkdirSync(OUT_DIR, { recursive: true });
  const stamp = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
  const outFile = path.join(OUT_DIR, `${stamp}_${v.id}_onchain.jsonl`);
  const write = (o: object) => fs.appendFileSync(outFile, JSON.stringify(o) + "\n");
  write({
    type: "meta", startedAt: new Date().toISOString(), label: LABEL, curve: v.id, curveLabel: v.label,
    mode: "onchain", threads: "-", rpc: RPC_URL, validator, programId: PROGRAM_ID.toBase58(),
    polls: POLLS, votersPerPoll: VOTERS_PER_POLL, cuLimit: CU_LIMIT,
    machine: { cpuModel: "" },
    git: { commit: sh("git rev-parse --short HEAD"), branch: sh("git rev-parse --abbrev-ref HEAD"), dirty: sh("git status --porcelain") !== "" },
  });

  console.log(`${v.label} on-chain | walidator ${validator["solana-core"]} | ${POLLS} x ${VOTERS_PER_POLL} glosow`);
  console.log(`Wyniki: ${path.relative(ROOT, outFile)}\n`);
  console.log("   run    CU tx   weryf.    vk_x  parowanie  bufory  handler-weryf.  tx[B]   oplata");

  let run = 0;
  let warnedNoStages = false;
  for (let p = 0; p < POLLS; p++) {
    const pollId = BigInt(Date.now()) * 10n + BigInt(p);
    const poll = pollAddress(PROGRAM_ID, payer.publicKey, pollId);
    const slot = await conn.getSlot("confirmed");
    const now = BigInt((await conn.getBlockTime(slot)) ?? Math.floor(Date.now() / 1000));
    await sendAndConfirmTransaction(conn, new Transaction().add(
      initializePollIx(payer.publicKey, poll, pollId, rootBytes, BigInt(LAMPORTS_PER_SOL / 10), now + 3600n, now + 7200n)
    ), [payer]);

    const voteId = voteIdFromPoll(poll);
    for (let i = 0; i < VOTERS_PER_POLL; i++) {
      const { path: mPath, indices } = tree.getMerklePath(i);
      const input = {
        priv_key: privKeys[i].toString(),
        vote: String(i % 2),
        salt: deterministicField(`anonvote-bench/salt/${pollId}/${i}`).toString(),
        merkle_path: mPath.map(String),
        merkle_indices: indices.map(String),
        merkle_root: root.toString(),
        vote_id: voteId.toString(),
      };
      const { proof, publicSignals } = await snarkjs.groth16.fullProve(input, v.wasm, v.zkey);
      const nullifier = hexToBytes32(BigInt(publicSignals[0]));
      const commitment = hexToBytes32(BigInt(publicSignals[1]));
      const proofBytes = serializeProof(v, proof);
      const nullifierAcc = PublicKey.findProgramAddressSync(
        [Buffer.from("nullifier"), poll.toBuffer(), Buffer.from(nullifier)], PROGRAM_ID
      )[0];

      const tx = new Transaction().add(
        ComputeBudgetProgram.setComputeUnitLimit({ units: CU_LIMIT }),
        castVoteIx(payer.publicKey, poll, nullifierAcc, proofBytes, nullifier, rootBytes, commitment)
      );
      let sig: string;
      try {
        sig = await sendAndConfirmTransaction(conn, tx, [payer], { commitment: "confirmed" });
      } catch (e: any) {
        const logs: string[] = e.logs ?? (await e.getLogs?.(conn).catch(() => [])) ?? [];
        logs.forEach((l) => console.error("  | " + l));
        throw new Error(
          `cast_vote nie przeszedl. Sprawdz, czy walidator ma build ${v.id} ` +
          `(dowod ${proofBytes.length} B; zly wariant programu daje blad deserializacji albo InvalidProof).`
        );
      }
      const txBytes = tx.serialize().length;
      const info = await conn.getTransaction(sig, { commitment: "confirmed", maxSupportedTransactionVersion: 0 });
      const logs = info?.meta?.logMessages ?? [];
      const st = stageCosts(checkpoints(logs));
      if (st.cuVerify === undefined && !warnedNoStages) {
        console.warn("  UWAGA: brak logow 'etap:' — program zbudowany bez feature bench-cu? Zapisuje tylko CU calej transakcji.");
        warnedNoStages = true;
      }

      run++;
      const rec = {
        type: "run", curve: v.id, mode: "onchain", threads: "-", run, warmup: false,
        poll: p, voter: i, signature: sig,
        cuTx: info?.meta?.computeUnitsConsumed, txBytes, feeLamports: info?.meta?.fee,
        proofBytes: proofBytes.length, ...st,
      };
      write(rec);
      const f = (x?: number, w = 8) => String(x ?? "-").padStart(w);
      console.log(`${f(run, 6)}${f(rec.cuTx, 9)}${f(st.cuVerify, 9)}${f(st.cuVkX)}${f(st.cuPairing, 11)}${f(st.cuPrep)}${f(st.cuHandlerOutsideVerify, 16)}${f(txBytes, 7)}${f(rec.feeLamports, 9)}`);
    }
  }

  for (const key of ["curve_bn128", "curve_bls12381"]) {
    const c = (globalThis as any)[key];
    if (c) await c.terminate();
  }
  console.log(`\nGotowe (${run} glosow). Podsumowanie: npm run bench:aggregate`);
}

main().catch((e) => {
  console.error(e.message ?? e);
  process.exit(1);
});
