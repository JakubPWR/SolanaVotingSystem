/**
 * app/src/index.ts
 * Demo CLI calego przeplywu glosowania na lokalnym walidatorze (ok. 30 s).
 *
 * Role (w prawdziwym systemie na roznych maszynach):
 *
 *   WYBORCY (ich urzadzenia)           ORGANIZATOR                    RELAYER
 *   ────────────────────────           ───────────                    ───────
 *   1. kazdy losuje priv_key,
 *      leaf = Poseidon(priv_key) ────▶ 2. zbiera TYLKO liscie,
 *                                         initialize_poll(root, depozyt, terminy)
 *   3. dowod ZK + PARAGON z saltem
 *      POST /relay ───────────────────────────────────────────────▶ cast_vote
 *                                      4. koniec glosowania (recznie albo termin)
 *   5. POST /reveal (salt z paragonu) ─────────────────────────────▶ reveal_vote
 *                                      6. koniec ujawniania (recznie albo termin)
 *   7. finalize_poll (moze kazdy) — wynik ostateczny, pieniadze wracaja do organizatora
 *   8. close_nullifiers — sprzatanie, rent nullifierow wraca do organizatora
 *
 * Uruchomienie (lokalny walidator z wgranym programem, po `anchor build`):
 *   npm run demo
 * Zmienne srodowiskowe:
 *   DEMO_MODE        manual (domyslnie) — organizator konczy fazy recznie (manual_close)
 *                    time — fazy wygasaja same po DEMO_VOTING_SECS / DEMO_REVEAL_SECS
 *   DEMO_VOTING_SECS dlugosc glosowania w trybie time (domyslnie 20)
 *   DEMO_REVEAL_SECS dlugosc ujawniania w trybie time (domyslnie 15)
 *   CLUSTER          adres RPC (domyslnie http://127.0.0.1:8899)
 *   WALLET           portfel organizatora (domyslnie ~/.config/solana/id.json)
 *   POLL_ID          numer glosowania organizatora (domyslnie: biezacy czas w ms)
 *   RELAYER_URL      zewnetrzny relayer (`npm run relayer`); bez niej demo
 *                    uruchamia wlasnego relayera w tym procesie
 *   VOTE_RECEIPT_DIR katalog paragonow (domyslnie ~/.solana-voting-zk/receipts)
 */

import * as anchor from "@coral-xyz/anchor";
import { Connection, Keypair, PublicKey } from "@solana/web3.js";
import * as os from "os";
import * as path from "path";
import { MerkleTree, hexToBytes32, TREE_LEVELS } from "../../scripts/generate-proof";
import { getPoseidonHasher } from "../../scripts/poseidon";
import { createVoterIdentity } from "../../scripts/voter";
import {
  createReceipt, defaultReceiptDir, loadReceipt, saveReceipt, updateReceipt,
} from "../../scripts/vote-receipt";
import { relayReveal, relayVote } from "../../scripts/relayer-client";
import { pollAddress } from "../../scripts/poll-address";
import {
  PHASE_LABEL, chainNow, formatTs, pollPhase, waitForChainTime,
} from "../../scripts/poll-phase";
import {
  CLUSTER, airdropIfNeeded, closeAllNullifiers, depositFor, hex, loadKeypair, nullifierAddress,
  prepareVote, programFor, short, sol, terminateSnarkjs, useRelayer,
} from "../../scripts/client";

const WALLET_PATH = process.env.WALLET || path.join(os.homedir(), ".config", "solana", "id.json");
const MODE = (process.env.DEMO_MODE ?? "manual") as "manual" | "time";
const VOTING_SECS = Number(process.env.DEMO_VOTING_SECS ?? 20);
const REVEAL_SECS = Number(process.env.DEMO_REVEAL_SECS ?? 15);

/** Wyborcy demo: kto jak glosuje i czy ujawnia glos. */
const VOTERS: { name: string; vote: 0 | 1 | null; reveals: boolean }[] = [
  { name: "Alicja",  vote: 1,    reveals: true },
  { name: "Bartek",  vote: 1,    reveals: true },
  { name: "Celina",  vote: 0,    reveals: true },
  { name: "Daniel",  vote: 1,    reveals: true },
  { name: "Ewa",     vote: 0,    reveals: false }, // zapomina ujawnic — glos sie nie liczy
  { name: "Filip",   vote: null, reveals: false }, // zarejestrowany, ale nie glosuje
];

const step = (n: number, title: string) => console.log(`\n--- Krok ${n}: ${title} ---`);

async function countdown(connection: Connection, until: number, label: string) {
  let last = -1;
  while (true) {
    const left = until - (await chainNow(connection));
    if (left <= 0) break;
    if (left !== last && (left % 5 === 0 || left <= 3)) console.log(`  ${label}: zostalo ${left} s`);
    last = left;
    await new Promise((r) => setTimeout(r, 500));
  }
}

async function main() {
  console.log("==========================================");
  console.log(" Solana ZK Voting — Demo CLI");
  console.log("==========================================");

  const connection = new Connection(CLUSTER, "confirmed");

  // Organizator: STALY portfel; kazde uruchomienie to nowe glosowanie (inny poll_id)
  const organizer = loadKeypair(WALLET_PATH);
  await airdropIfNeeded(connection, organizer.publicKey, 2);
  const program = programFor(connection, organizer);
  const pollId = BigInt(process.env.POLL_ID ?? Date.now());

  const relayer = await useRelayer(connection, program.programId, Keypair.generate());
  const hash = await getPoseidonHasher();

  console.log(`Klaster:     ${CLUSTER}`);
  console.log(`Program:     ${program.programId.toBase58()}`);
  console.log(`Organizator: ${organizer.publicKey.toBase58()}`);
  console.log(`Relayer:     ${relayer.label}`);
  console.log(`Tryb:        ${MODE === "manual"
    ? "manual — organizator konczy fazy recznie (manual_close)"
    : `time — glosowanie ${VOTING_SECS} s, ujawnianie ${REVEAL_SECS} s`}`);

  const orgStart = await connection.getBalance(organizer.publicKey);

  try {
    // ==========================================================
    step(1, "Wyborcy tworza tozsamosci lokalnie, organizator dostaje tylko liscie");
    const identities = VOTERS.map(() => createVoterIdentity(hash));
    VOTERS.forEach((v, i) =>
      console.log(`  ${v.name.padEnd(7)} lisc: 0x${short(identities[i].leaf.toString(16))}  (priv_key zostaje u wyborcy)`)
    );
    const leaves = identities.map((id) => id.leaf); // jedyne dane organizatora, publiczne

    // ==========================================================
    step(2, "Organizator buduje drzewo i otwiera glosowanie z depozytem i terminami");
    const root = MerkleTree.fromLeaves(TREE_LEVELS, hash, leaves).getRoot();
    const deposit = await depositFor(connection, VOTERS.length);
    const now = await chainNow(connection);
    // W trybie manual terminy sa odlegle — fazy konczy organizator (flaga jest publiczna)
    const votingEndsAt = now + (MODE === "time" ? VOTING_SECS : 3600);
    const revealEndsAt = votingEndsAt + (MODE === "time" ? REVEAL_SECS : 3600);

    const pollPda = pollAddress(program.programId, organizer.publicKey, pollId);
    await program.methods
      .initializePoll(
        new anchor.BN(pollId.toString()),
        Array.from(hexToBytes32(root)),
        new anchor.BN(deposit),
        new anchor.BN(votingEndsAt),
        new anchor.BN(revealEndsAt),
        true, // manual_close — w trybie time po prostu z niego nie korzystamy
      )
      .accounts({ authority: organizer.publicKey, poll: pollPda } as any)
      .rpc();
    console.log(`  Glosowanie nr ${pollId}: ${pollPda.toBase58()}`);
    console.log(`  Zarejestrowanych: ${leaves.length}, depozyt: ${sol(deposit)}`);
    console.log(`  Koniec glosowania:  ${formatTs(votingEndsAt)}`);
    console.log(`  Koniec ujawniania:  ${formatTs(revealEndsAt)}`);
    console.log(`  manual_close: tak (widoczne na lancuchu dla kazdego wyborcy)`);

    // ==========================================================
    step(3, "Wyborcy glosuja przez relayera (paragon z saltem zapisany PRZED wyslaniem)");
    const onChain = await program.account.poll.fetch(pollPda);
    const onChainRoot = BigInt("0x" + hex(onChain.merkleRoot as number[]));
    // Kazdy wyborca ma wlasne urzadzenie => wlasny katalog paragonow
    const receiptDir = (name: string) =>
      path.join(defaultReceiptDir(), `demo-${pollId}`, name.toLowerCase());
    const nullifiers: PublicKey[] = [];

    for (const [i, v] of VOTERS.entries()) {
      if (v.vote === null) {
        console.log(`  ${v.name.padEnd(7)} nie glosuje`);
        continue;
      }
      const { proof, salt } = await prepareVote({
        hash, identity: identities[i], leaves, pollPda, onChainRoot, vote: v.vote,
      });
      saveReceipt(createReceipt(pollPda.toBase58(), v.vote, salt, proof, revealEndsAt), receiptDir(v.name));
      const sig = await relayVote(relayer.url, pollPda, proof);
      updateReceipt(pollPda.toBase58(), { castSignature: sig }, receiptDir(v.name));
      nullifiers.push(nullifierAddress(program.programId, pollPda, proof.nullifier));
      console.log(`  ${v.name.padEnd(7)} zaglosowal(a) — na lancuchu tylko commitment 0x${short(hex(proof.voteCommitment))}`);
    }
    console.log(`  Oddane glosy: ${(await program.account.poll.fetch(pollPda)).totalVotes.toString()} (tresc nieznana do ujawnienia)`);

    // ==========================================================
    step(4, "Koniec glosowania");
    if (MODE === "manual") {
      await program.methods.endVoting().accounts({ authority: organizer.publicKey, poll: pollPda } as any).rpc();
      console.log("  Organizator zakonczyl glosowanie recznie (end_voting).");
    } else {
      await countdown(connection, votingEndsAt, "glosowanie");
      console.log("  Termin glosowania minal — program sam przestal przyjmowac glosy.");
    }

    // ==========================================================
    step(5, "Wyborcy ujawniaja glosy z paragonow, przez relayera");
    if (MODE === "manual") await waitForChainTime(connection, (await program.account.poll.fetch(pollPda)).votingEndsAt.toNumber());
    for (const v of VOTERS) {
      if (v.vote === null) continue;
      if (!v.reveals) {
        console.log(`  ${v.name.padEnd(7)} nie ujawnia glosu (zapomnial(a)) — ten glos sie nie policzy`);
        continue;
      }
      const receipt = loadReceipt(pollPda.toBase58(), receiptDir(v.name))!;
      const sig = await relayReveal(relayer.url, receipt);
      updateReceipt(pollPda.toBase58(), { revealSignature: sig }, receiptDir(v.name));
      console.log(`  ${v.name.padEnd(7)} ujawnil(a): ${receipt.vote === 1 ? "ZA" : "PRZECIW"}`);
    }

    // ==========================================================
    step(6, "Koniec ujawniania");
    if (MODE === "manual") {
      await program.methods.endReveal().accounts({ authority: organizer.publicKey, poll: pollPda } as any).rpc();
      console.log("  Organizator zakonczyl ujawnianie recznie (end_reveal).");
    } else {
      await countdown(connection, revealEndsAt, "ujawnianie");
      console.log("  Termin ujawniania minal.");
    }
    await waitForChainTime(connection, (await program.account.poll.fetch(pollPda)).revealEndsAt.toNumber());

    // ==========================================================
    step(7, "Finalizacja — wynik ostateczny, pieniadze wracaja do organizatora");
    const pollBefore = await connection.getBalance(pollPda);
    await program.methods
      .finalizePoll()
      .accounts({ caller: organizer.publicKey, poll: pollPda, authority: organizer.publicKey } as any)
      .rpc();
    const pollAfter = await connection.getBalance(pollPda);
    const info = await connection.getAccountInfo(pollPda);
    console.log(`  Zwrocone organizatorowi: ${sol(pollBefore - pollAfter)} (rent + reszta depozytu)`);
    console.log(`  Konto Poll zostaje jako trwaly zapis wyniku: ${info!.data.length} B, ${sol(pollAfter)} rentu`);

    // ==========================================================
    step(8, "Sprzatanie: zamkniecie kont nullifierow");
    const fromNullifiers = await closeAllNullifiers(program, pollPda, organizer.publicKey, nullifiers);
    console.log(`  Zamknieto ${nullifiers.length} kont, zwrocono: ${sol(fromNullifiers)}`);

    // ==========================================================
    const p = await program.account.poll.fetch(pollPda);
    const unrevealed = p.totalVotes.toNumber() - p.votesYes.toNumber() - p.votesNo.toNumber();
    const orgEnd = await connection.getBalance(organizer.publicKey);
    console.log("\n==========================================");
    console.log(" WYNIK (zapisany na lancuchu na stale)");
    console.log("==========================================");
    console.log(`  Faza:          ${PHASE_LABEL[pollPhase(p, await chainNow(connection))]}`);
    console.log(`  Zarejestrowani: ${leaves.length}, oddane glosy: ${p.totalVotes.toString()}`);
    console.log(`  ZA:            ${p.votesYes.toString()}`);
    console.log(`  PRZECIW:       ${p.votesNo.toString()}`);
    console.log(`  Nieujawnione:  ${unrevealed} (nie licza sie)`);
    console.log(`\n  Koszt glosowania dla organizatora: ${sol(orgStart - orgEnd)}`);
    console.log(`  (depozyt ${sol(deposit)} pokryl koszty relayera; wiekszosc wrocila po finalizacji)`);
  } finally {
    await relayer.close();
    await terminateSnarkjs();
  }
}

main().catch((err) => {
  console.error("\nBlad:", err.message ?? err);
  process.exit(1);
});
