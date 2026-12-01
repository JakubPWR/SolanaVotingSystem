/**
 * relayer/server.ts — relayer glosow.
 *
 * Wyborca NIE wysyla cast_vote ze swojego portfela (adres podpisujacego jest
 * publiczny i zdradzalby, kto glosowal). Zamiast tego przesyla argumenty
 * instrukcji do relayera, a ten podpisuje i placi. Na lancuchu kazdy glos
 * wyglada tak samo: "portfel relayera -> cast_vote(nullifier, commitment)".
 *
 * Dlaczego to bezpieczne:
 *   - relayer nie zmieni glosu: dowod ZK wiaze nullifier i commitment,
 *   - relayer nie zna glosu (widzi tylko commitment) ani priv_key,
 *   - koszty zwraca mu program z depozytu Poll (cast_vote), wiec nic nie traci,
 *   - przed wyslaniem transakcja jest symulowana — za odrzucony dowod relayer nie placi.
 * Jedyne, co relayer moze zrobic zle, to NIE wyslac glosu (cenzura) — dlatego
 * wyborca powinien miec kilku relayerow albo mozliwosc wyslania samemu.
 *
 * API:
 *   GET  /health -> { relayer: "<pubkey>" }
 *   POST /relay  <- { poll, proofBytes, nullifier, merkleRoot, voteCommitment }
 *                   (poll: base58; reszta: hex, proofBytes 256 B, pozostale 32 B)
 *                -> 200 { signature } | 400/500 { error }
 *   POST /reveal <- { poll, vote, salt }   (w fazie ujawniania; vote: 0|1, salt: hex 32 B)
 *                -> 200 { signature } | 400/500 { error }
 *                Ujawnienie tez idzie przez relayera: gdyby wyborca ujawnil glos
 *                swoim portfelem, powiazalby siebie z trescia glosu.
 *
 * Uruchomienie (po `anchor build`):
 *   RPC_URL=http://127.0.0.1:8899 RELAYER_KEYPAIR=~/.config/solana/id.json \
 *   PORT=8787 RELAY_DELAY_MS=0 npm run relayer
 */

import * as http from "http";
import * as fs from "fs";
import * as path from "path";
import { AddressInfo } from "net";
import * as anchor from "@coral-xyz/anchor";
import {
  ComputeBudgetProgram,
  Connection,
  Keypair,
  PublicKey,
} from "@solana/web3.js";
import type { VotingZk } from "../target/types/voting_zk";
import {
  Phase, chainNow, formatTs, phaseIsUncertain, pollPhase, relativeTime,
} from "../scripts/poll-phase";

/** Limit CU dla cast_vote — weryfikacja Groth16 przekracza domyslne 200k. */
export const CAST_VOTE_CU_LIMIT = 1_400_000;
const MAX_BODY_BYTES = 16 * 1024;

export interface RelayerOptions {
  connection: Connection;
  /** Portfel relayera: podpisuje i placi za transakcje. */
  keypair: Keypair;
  /** Domyslnie adres z IDL (declare_id!). */
  programId?: PublicKey;
  /** 0 = losowy wolny port. */
  port?: number;
  /** Maksymalne losowe opoznienie przed wyslaniem (ms) — utrudnia korelacje czasowa. */
  maxDelayMs?: number;
  /** Origin dopuszczony przez CORS (domyslnie "*"; relayer nie uzywa ciasteczek). */
  allowOrigin?: string;
  /** Adres nasluchu (domyslnie 127.0.0.1). */
  host?: string;
}

export interface RunningRelayer {
  url: string;
  publicKey: PublicKey;
  close(): Promise<void>;
}

/** Blad zwracany klientowi jako 400 (zly request albo odrzucony glos). */
class RelayError extends Error {}

function loadIdl(programId?: PublicKey): VotingZk {
  const idlPath = path.join(__dirname, "..", "target", "idl", "voting_zk.json");
  if (!fs.existsSync(idlPath)) {
    throw new Error("Brak target/idl/voting_zk.json — uruchom najpierw: anchor build");
  }
  const idl = JSON.parse(fs.readFileSync(idlPath, "utf8"));
  if (programId) idl.address = programId.toBase58();
  return idl as VotingZk;
}

function hexToBytes(value: unknown, len: number, field: string): number[] {
  if (typeof value !== "string" || !/^(0x)?[0-9a-fA-F]*$/.test(value)) {
    throw new RelayError(`${field}: oczekiwano hex`);
  }
  const hex = value.replace(/^0x/, "");
  if (hex.length !== len * 2) {
    throw new RelayError(`${field}: oczekiwano ${len} bajtow, jest ${hex.length / 2}`);
  }
  return Array.from(Buffer.from(hex, "hex"));
}

function parsePubkey(value: unknown, field: string): PublicKey {
  try {
    return new PublicKey(value as string);
  } catch {
    throw new RelayError(`${field}: niepoprawny adres`);
  }
}

/** Wyciaga czytelny powod odrzucenia z logow symulacji (np. "InvalidProof"). */
function failureReason(logs: string[] | null | undefined, err: unknown): string {
  const anchorErr = logs?.find((l) => l.includes("Error Code:"));
  if (anchorErr) return anchorErr.slice(anchorErr.indexOf("Error Code:"));
  const inUse = logs?.find((l) => l.includes("already in use"));
  if (inUse) return "Nullifier juz uzyty (already in use) — ten glos zostal juz oddany";
  return `Symulacja nie powiodla sie: ${JSON.stringify(err)}`;
}

function readJson(req: http.IncomingMessage): Promise<any> {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks: Buffer[] = [];
    req.on("data", (chunk: Buffer) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        reject(new RelayError("Za duze zapytanie"));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString("utf8")));
      } catch {
        reject(new RelayError("Niepoprawny JSON"));
      }
    });
    req.on("error", reject);
  });
}

function send(res: http.ServerResponse, status: number, body: object) {
  res.writeHead(status, { "Content-Type": "application/json" });
  res.end(JSON.stringify(body));
}

export async function startRelayer(opts: RelayerOptions): Promise<RunningRelayer> {
  const { connection, keypair } = opts;
  const provider = new anchor.AnchorProvider(
    connection,
    new anchor.Wallet(keypair),
    { commitment: "confirmed" }
  );
  const program = new anchor.Program<VotingZk>(loadIdl(opts.programId), provider);

  async function relay(body: any): Promise<string> {
    const poll           = parsePubkey(body?.poll, "poll");
    const proofBytes     = hexToBytes(body?.proofBytes, 256, "proofBytes");
    const nullifier      = hexToBytes(body?.nullifier, 32, "nullifier");
    const merkleRoot     = hexToBytes(body?.merkleRoot, 32, "merkleRoot");
    const voteCommitment = hexToBytes(body?.voteCommitment, 32, "voteCommitment");

    // Tanie sprawdzenia przed symulacja
    const pollAcc = await program.account.poll.fetchNullable(poll);
    if (!pollAcc) throw new RelayError("Nie ma takiego glosowania (Poll)");
    await requirePhase(pollAcc, "voting");

    const [nullifierPda] = PublicKey.findProgramAddressSync(
      [Buffer.from("nullifier"), poll.toBuffer(), Buffer.from(nullifier)],
      program.programId
    );

    const tx = await program.methods
      .castVote(proofBytes, nullifier, merkleRoot, voteCommitment)
      .accounts({
        payer:            keypair.publicKey,
        poll,
        nullifierAccount: nullifierPda,
        systemProgram:    anchor.web3.SystemProgram.programId,
      } as any)
      .preInstructions([
        ComputeBudgetProgram.setComputeUnitLimit({ units: CAST_VOTE_CU_LIMIT }),
      ])
      .transaction();

    return submit(tx);
  }

  /**
   * Tanie sprawdzenie fazy wg czasu LANCUCHA, przed symulacja — z czytelnym
   * komunikatem o terminie. Ostatecznie i tak decyduje program.
   */
  async function requirePhase(pollAcc: any, wanted: Phase) {
    const now = await chainNow(connection);
    const phase = pollPhase(pollAcc, now);
    // Przy granicy fazy czas RPC bywa ~1 s za zegarem programu — nie odmawiamy
    // na zapas, tylko zostawiamy decyzje symulacji (ona widzi zegar programu).
    if (phase === wanted || phaseIsUncertain(pollAcc, now)) return;
    const votingEnd = pollAcc.votingEndsAt.toNumber();
    const revealEnd = pollAcc.revealEndsAt.toNumber();
    if (wanted === "voting") {
      throw new RelayError(
        `Glosowanie sie zakonczylo ${relativeTime(votingEnd, now)} (${formatTs(votingEnd)})`
      );
    }
    if (phase === "voting") {
      throw new RelayError(
        `Glosowanie jeszcze trwa — ujawnianie od ${formatTs(votingEnd)} (${relativeTime(votingEnd, now)})`
      );
    }
    throw new RelayError(
      `Termin ujawniania minal ${relativeTime(revealEnd, now)} (${formatTs(revealEnd)})`
    );
  }

  async function reveal(body: any): Promise<string> {
    const poll = parsePubkey(body?.poll, "poll");
    const vote = body?.vote;
    if (vote !== 0 && vote !== 1) throw new RelayError("vote: oczekiwano 0 albo 1");
    const salt = hexToBytes(body?.salt, 32, "salt");

    const pollAcc = await program.account.poll.fetchNullable(poll);
    if (!pollAcc) throw new RelayError("Nie ma takiego glosowania (Poll)");
    await requirePhase(pollAcc, "reveal");

    const tx = await program.methods
      .revealVote(vote, salt)
      .accounts({ payer: keypair.publicKey, poll } as any)
      .transaction();

    return submit(tx);
  }

  /**
   * Wspolna sciezka: podpis -> symulacja -> (opoznienie) -> wyslanie.
   * Symulacja przed wyslaniem: odrzucona transakcja nie kosztuje relayera nic.
   */
  async function submit(tx: anchor.web3.Transaction): Promise<string> {
    const { blockhash, lastValidBlockHeight } = await connection.getLatestBlockhash("confirmed");
    tx.feePayer = keypair.publicKey;
    tx.recentBlockhash = blockhash;
    tx.sign(keypair);

    const sim = await connection.simulateTransaction(tx);
    if (sim.value.err) {
      throw new RelayError(failureReason(sim.value.logs, sim.value.err));
    }

    if (opts.maxDelayMs && opts.maxDelayMs > 0) {
      await new Promise((r) => setTimeout(r, Math.floor(Math.random() * opts.maxDelayMs!)));
    }

    const signature = await connection.sendRawTransaction(tx.serialize());
    const conf = await connection.confirmTransaction(
      { signature, blockhash, lastValidBlockHeight },
      "confirmed"
    );
    if (conf.value.err) {
      throw new Error(`Transakcja ${signature} nie przeszla: ${JSON.stringify(conf.value.err)}`);
    }
    return signature;
  }

  const server = http.createServer(async (req, res) => {
    // CORS: przegladarka wyborcy wysyla glos z innego originu (aplikacja web/).
    // Celowo BEZ ciasteczek/credentials — relayer nie ma wiedziec, kto jest zalogowany.
    res.setHeader("Access-Control-Allow-Origin", opts.allowOrigin ?? "*");
    res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
    res.setHeader("Access-Control-Allow-Headers", "Content-Type");
    if (req.method === "OPTIONS") {
      res.writeHead(204);
      return res.end();
    }
    try {
      if (req.method === "GET" && req.url === "/health") {
        return send(res, 200, { relayer: keypair.publicKey.toBase58() });
      }
      if (req.method === "POST" && req.url === "/relay") {
        const signature = await relay(await readJson(req));
        return send(res, 200, { signature });
      }
      if (req.method === "POST" && req.url === "/reveal") {
        const signature = await reveal(await readJson(req));
        return send(res, 200, { signature });
      }
      send(res, 404, { error: "Nieznany endpoint" });
    } catch (e: any) {
      if (e instanceof RelayError) return send(res, 400, { error: e.message });
      console.error("[relayer]", e);
      send(res, 500, { error: "Blad wewnetrzny relayera" });
    }
  });

  await new Promise<void>((resolve) => server.listen(opts.port ?? 0, opts.host ?? "127.0.0.1", resolve));
  const { port } = server.address() as AddressInfo;

  return {
    url: `http://127.0.0.1:${port}`,
    publicKey: keypair.publicKey,
    close: () => new Promise<void>((resolve, reject) =>
      server.close((err) => (err ? reject(err) : resolve()))
    ),
  };
}

// ============================================================
// Uruchomienie jako samodzielny proces
// ============================================================

if (require.main === module) {
  const expandHome = (p: string) => p.replace(/^~(?=\/)/, process.env.HOME!);
  const keypairPath = expandHome(
    process.env.RELAYER_KEYPAIR || path.join(process.env.HOME!, ".config", "solana", "id.json")
  );
  const keypair = Keypair.fromSecretKey(
    Uint8Array.from(JSON.parse(fs.readFileSync(keypairPath, "utf8")))
  );
  const connection = new Connection(process.env.RPC_URL || "http://127.0.0.1:8899", "confirmed");

  startRelayer({
    connection,
    keypair,
    port: Number(process.env.PORT || 8787),
    maxDelayMs: Number(process.env.RELAY_DELAY_MS || 0),
    allowOrigin: process.env.RELAYER_ALLOW_ORIGIN,
  })
    .then((r) => console.log(`Relayer ${r.publicKey.toBase58()} nasluchuje na ${r.url}`))
    .catch((e) => {
      console.error(e.message ?? e);
      process.exit(1);
    });
}
