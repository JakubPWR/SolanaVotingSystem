/**
 * manual-poll.ts — reczne przeprowadzenie glosowania krok po kroku (np. na prezentacji).
 *
 * Kazda komenda odpowiada jednej roli. Pliki rol trafiaja do folderu manual/
 * (jest w .gitignore, bo sa tam klucze prywatne):
 *
 *   manual/organizer.wallet.json        portfel organizatora
 *   manual/relayer.wallet.json          portfel relayera — podpisuje i oplaca glosy wyborcow
 *   manual/voters/<imie>.secret.json    priv_key wyborcy (ZK) — NIGDY nie trafia do organizatora
 *   manual/voters/<imie>.leaf.json      lisc = Poseidon(priv_key) — jedyne, co dostaje organizator
 *   manual/receipts/<imie>/<poll>.json  paragon glosu (glos + salt) — potrzebny do ujawnienia
 *   manual/poll.json                    biezace glosowanie + publiczna lista lisci
 *
 * Przeplyw:
 *   npm run poll -- organizer-new
 *   npm run poll -- voter-new alicja            (i tak dla kazdego wyborcy)
 *   npm run poll -- init                        (domyslnie: reczne konczenie faz)
 *   npm run poll -- vote alicja 1
 *   npm run poll -- status
 *   npm run poll -- end-voting                  (organizator; albo poczekaj na termin)
 *   npm run poll -- reveal alicja               (albo: reveal --all)
 *   npm run poll -- end-reveal                  (organizator; albo poczekaj na termin)
 *   npm run poll -- finalize                    (moze kazdy)
 *   npm run poll -- cleanup                     (zamyka nullifiery, rent do organizatora)
 *
 * Wyborcy NIE uzywaja wlasnych portfeli — glos i ujawnienie wysyla relayer, wiec
 * na lancuchu nie widac, kto glosowal.
 *
 * Zmienne: CLUSTER (domyslnie localnet), RELAYER_URL (zewnetrzny relayer; bez niej
 * relayer startuje na czas komendy z portfelem manual/relayer.wallet.json).
 */

import * as anchor from "@coral-xyz/anchor";
import { Connection, Keypair, PublicKey } from "@solana/web3.js";
import * as fs from "fs";
import * as path from "path";
import { MerkleTree, TREE_LEVELS, hexToBytes32 } from "./generate-proof";
import { getPoseidonHasher } from "./poseidon";
import { createVoterIdentity } from "./voter";
import { pollAddress } from "./poll-address";
import { PHASE_LABEL, chainNow, formatTs, pollPhase, relativeTime } from "./poll-phase";
import { relayReveal, relayVote } from "./relayer-client";
import {
  createReceipt, loadReceipt, revealReminder, saveReceipt, updateReceipt,
} from "./vote-receipt";
import {
  CLUSTER, airdropIfNeeded, closeAllNullifiers, depositFor, errorReason, hex, loadKeypair,
  loadOrCreateKeypair, nullifierAddress, prepareVote, programFor, short, sol,
  terminateSnarkjs, useRelayer,
} from "./client";

const DIR = path.join(__dirname, "..", "manual");
const VOTERS_DIR = path.join(DIR, "voters");
const RECEIPTS_DIR = path.join(DIR, "receipts");
const POLL_FILE = path.join(DIR, "poll.json");
const ORGANIZER_FILE = path.join(DIR, "organizer.wallet.json");
const RELAYER_FILE = path.join(DIR, "relayer.wallet.json");

const connection = new Connection(CLUSTER, "confirmed");

interface PollFile {
  poll: string;
  authority: string;
  pollId: string;
  /** imie -> lisc; publiczna lista lisci (imiona tylko dla wygody prezentacji) */
  voters: { name: string; leaf: string }[];
}

// ============================================================
// Pliki
// ============================================================

function writeJson(file: string, data: unknown, mode = 0o644) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, JSON.stringify(data, null, 2), { mode });
}

function readJson<T>(file: string): T {
  if (!fs.existsSync(file)) throw new Error(`Brak pliku ${path.relative(process.cwd(), file)}`);
  return JSON.parse(fs.readFileSync(file, "utf8"));
}

const checkName = (name: string) => {
  if (!/^[\p{L}\d_-]{1,32}$/u.test(name)) throw new Error(`Niepoprawne imie: ${name}`);
  return name.toLowerCase();
};
const receiptDir = (name: string) => path.join(RECEIPTS_DIR, name);

function organizer(): Keypair {
  if (!fs.existsSync(ORGANIZER_FILE)) throw new Error("Brak organizatora. Uruchom: organizer-new");
  return loadKeypair(ORGANIZER_FILE);
}

function currentPoll(): PollFile {
  return readJson<PollFile>(POLL_FILE);
}

/** "90", "90s", "15m", "2h" -> sekundy */
function parseDuration(s: string): number {
  const m = s.match(/^(\d+)\s*(s|m|h)?$/);
  if (!m) throw new Error(`Niepoprawny czas: ${s} (np. 90s, 15m, 2h)`);
  return Number(m[1]) * ({ s: 1, m: 60, h: 3600 } as const)[(m[2] ?? "s") as "s" | "m" | "h"];
}

function option(args: string[], name: string): string | undefined {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : undefined;
}

async function withRelayer<T>(fn: (url: string) => Promise<T>): Promise<T> {
  const relayer = await useRelayer(connection, programFor(connection, Keypair.generate()).programId,
    loadOrCreateKeypair(RELAYER_FILE));
  try {
    return await fn(relayer.url);
  } finally {
    await relayer.close();
  }
}

// ============================================================
// Komendy
// ============================================================

/** ORGANIZATOR: tworzy swoj portfel. */
async function organizerNew() {
  if (fs.existsSync(ORGANIZER_FILE)) throw new Error("manual/organizer.wallet.json juz istnieje");
  const kp = loadOrCreateKeypair(ORGANIZER_FILE);
  await airdropIfNeeded(connection, kp.publicKey, 2);
  console.log(`Organizator: ${kp.publicKey.toBase58()}`);
}

/** WYBORCA: tworzy tozsamosc ZK lokalnie. Organizatorowi przekazuje tylko lisc. */
async function voterNew(rawName: string) {
  const name = checkName(rawName);
  const secret = path.join(VOTERS_DIR, `${name}.secret.json`);
  if (fs.existsSync(secret)) throw new Error(`Wyborca ${name} juz istnieje`);
  const id = createVoterIdentity(await getPoseidonHasher());
  writeJson(secret, { privKey: id.privKey.toString() }, 0o600);
  writeJson(path.join(VOTERS_DIR, `${name}.leaf.json`), { leaf: id.leaf.toString() });
  console.log(`Wyborca ${name}`);
  console.log(`  lisc (do organizatora): 0x${short(id.leaf.toString(16))}`);
  console.log(`  priv_key zostaje w manual/voters/${name}.secret.json`);
}

/**
 * ORGANIZATOR: zbiera TYLKO liscie, buduje drzewo, otwiera glosowanie.
 *   --auto          bez recznego konczenia faz (terminy nienaruszalne, ujawnianie min. 1h)
 *   --voting 15m    dlugosc glosowania (domyslnie 1h)
 *   --reveal 15m    dlugosc ujawniania (domyslnie 1h)
 */
async function init(args: string[]) {
  const org = organizer();
  await airdropIfNeeded(connection, org.publicKey, 2);
  const program = programFor(connection, org);
  const hash = await getPoseidonHasher();

  const leafFiles = fs.existsSync(VOTERS_DIR)
    ? fs.readdirSync(VOTERS_DIR).filter((f) => f.endsWith(".leaf.json")).sort()
    : [];
  if (leafFiles.length === 0) throw new Error("Brak wyborcow. Uruchom najpierw: voter-new <imie>");
  const voters = leafFiles.map((f) => ({
    name: f.replace(".leaf.json", ""),
    leaf: readJson<{ leaf: string }>(path.join(VOTERS_DIR, f)).leaf,
  }));
  const leaves = voters.map((v) => BigInt(v.leaf));

  const manual = !args.includes("--auto");
  const votingSecs = parseDuration(option(args, "--voting") ?? "1h");
  const revealSecs = parseDuration(option(args, "--reveal") ?? "1h");

  const root = MerkleTree.fromLeaves(TREE_LEVELS, hash, leaves).getRoot();
  const pollId = BigInt(Date.now());
  const poll = pollAddress(program.programId, org.publicKey, pollId);
  const deposit = await depositFor(connection, leaves.length);
  const now = await chainNow(connection);

  const sig = await program.methods
    .initializePoll(
      new anchor.BN(pollId.toString()),
      Array.from(hexToBytes32(root)),
      new anchor.BN(deposit),
      new anchor.BN(now + votingSecs),
      new anchor.BN(now + votingSecs + revealSecs),
      manual,
    )
    .accounts({ authority: org.publicKey, poll } as any)
    .rpc();

  writeJson(POLL_FILE, {
    poll: poll.toBase58(),
    authority: org.publicKey.toBase58(),
    pollId: pollId.toString(),
    voters,
  } satisfies PollFile);

  console.log(`Glosowanie otwarte: ${poll.toBase58()} (nr ${pollId})`);
  console.log(`  wyborcow w drzewie: ${voters.length} (${voters.map((v) => v.name).join(", ")})`);
  console.log(`  depozyt na koszty relayera: ${sol(deposit)}`);
  console.log(`  koniec glosowania: ${formatTs(now + votingSecs)}`);
  console.log(`  koniec ujawniania: ${formatTs(now + votingSecs + revealSecs)}`);
  console.log(`  reczne konczenie faz: ${manual ? "TAK (end-voting / end-reveal)" : "NIE (tylko terminy)"}`);
  console.log(`  transakcja: ${sig}`);
}

/** WYBORCA: dowod ZK z publicznej listy lisci, paragon, glos przez relayera. */
async function vote(rawName: string, choice: string) {
  const name = checkName(rawName);
  if (choice !== "0" && choice !== "1") throw new Error("Glos musi byc 0 (przeciw) albo 1 (za)");
  const pf = currentPoll();
  const poll = new PublicKey(pf.poll);
  const hash = await getPoseidonHasher();
  const program = programFor(connection, Keypair.generate()); // tylko odczyt

  const privKey = BigInt(readJson<{ privKey: string }>(path.join(VOTERS_DIR, `${name}.secret.json`)).privKey);
  const identity = { privKey, leaf: hash([privKey]) };

  // Root bierzemy z lancucha — to on jest zrodlem prawdy, nie plik od organizatora
  const onChain = await program.account.poll.fetch(poll);
  const onChainRoot = BigInt("0x" + hex(onChain.merkleRoot as number[]));
  const { proof, salt } = await prepareVote({
    hash, identity, leaves: pf.voters.map((v) => BigInt(v.leaf)), pollPda: poll, onChainRoot,
    vote: choice === "1" ? 1 : 0,
  });

  // Paragon PRZED wyslaniem — bez saltu glosu nie da sie ujawnic
  saveReceipt(createReceipt(pf.poll, choice === "1" ? 1 : 0, salt, proof, onChain.revealEndsAt.toNumber()),
    receiptDir(name));
  const sig = await withRelayer((url) => relayVote(url, poll, proof));
  updateReceipt(pf.poll, { castSignature: sig }, receiptDir(name));

  console.log(`${name} zaglosowal(a) przez relayera. Transakcja: ${sig}`);
  console.log(`  nullifier:  0x${short(hex(proof.nullifier))}`);
  console.log(`  commitment: 0x${short(hex(proof.voteCommitment))}  (tresc glosu ukryta do ujawnienia)`);
  console.log(`  paragon:    manual/receipts/${name}/${pf.poll}.json`);
}

/** ORGANIZATOR: reczne zakonczenie fazy (tylko przy manual_close). */
async function endPhase(which: "voting" | "reveal") {
  const org = organizer();
  const program = programFor(connection, org);
  const poll = new PublicKey(currentPoll().poll);
  const m = which === "voting" ? program.methods.endVoting() : program.methods.endReveal();
  const sig = await m.accounts({ authority: org.publicKey, poll } as any).rpc();
  console.log(`${which === "voting" ? "Glosowanie" : "Ujawnianie"} zakonczone recznie. Transakcja: ${sig}`);
}

/** WYBORCA: ujawnia glos z paragonu przez relayera. `--all` = wszyscy z paragonem. */
async function reveal(target: string) {
  const pf = currentPoll();
  const names = target === "--all" ? pf.voters.map((v) => v.name) : [checkName(target)];
  await withRelayer(async (url) => {
    for (const name of names) {
      const receipt = loadReceipt(pf.poll, receiptDir(name));
      if (!receipt) {
        if (target !== "--all") throw new Error(`${name} nie ma paragonu — nie glosowal(a) w tym glosowaniu`);
        continue;
      }
      if (receipt.revealSignature) {
        console.log(`${name}: juz ujawnione`);
        continue;
      }
      try {
        const sig = await relayReveal(url, receipt);
        updateReceipt(pf.poll, { revealSignature: sig }, receiptDir(name));
        console.log(`${name}: ujawniono glos ${receipt.vote === 1 ? "ZA" : "PRZECIW"}. Transakcja: ${sig}`);
      } catch (e) {
        if (target !== "--all") throw e;
        console.log(`${name}: nie udalo sie — ${errorReason(e)}`);
      }
    }
  });
}

/** KAZDY: wynik ostateczny; pieniadze trafiaja do organizatora niezaleznie od wywolujacego. */
async function finalize() {
  const pf = currentPoll();
  const caller = fs.existsSync(ORGANIZER_FILE) ? organizer() : loadOrCreateKeypair(RELAYER_FILE);
  const program = programFor(connection, caller);
  const poll = new PublicKey(pf.poll);
  const before = await connection.getBalance(poll);
  const sig = await program.methods
    .finalizePoll()
    .accounts({ caller: caller.publicKey, poll, authority: new PublicKey(pf.authority) } as any)
    .rpc();
  const after = await connection.getBalance(poll);
  const p = await program.account.poll.fetch(poll);
  console.log(`Glosowanie sfinalizowane. Transakcja: ${sig}`);
  console.log(`  WYNIK: ZA ${p.votesYes.toString()}, PRZECIW ${p.votesNo.toString()}, ` +
    `nieujawnione ${p.totalVotes.toNumber() - p.votesYes.toNumber() - p.votesNo.toNumber()}`);
  console.log(`  zwrocono organizatorowi: ${sol(before - after)} (rent + reszta depozytu)`);
  console.log(`  konto Poll zostaje jako trwaly zapis wyniku (${sol(after)} rentu)`);
}

/** KAZDY: zamyka nullifiery sfinalizowanego glosowania (z paragonow), rent do organizatora. */
async function cleanup() {
  const pf = currentPoll();
  const program = programFor(connection, organizer());
  const poll = new PublicKey(pf.poll);
  const nullifiers = pf.voters
    .map((v) => loadReceipt(pf.poll, receiptDir(v.name)))
    .filter((r) => r?.castSignature)
    .map((r) => nullifierAddress(program.programId, poll, Buffer.from(r!.nullifier, "hex")));
  const returned = await closeAllNullifiers(program, poll, new PublicKey(pf.authority), nullifiers);
  console.log(`Zamknieto konta nullifierow (${nullifiers.length}). Zwrocono organizatorowi: ${sol(returned)}`);
}

/** KAZDY: stan glosowania na lancuchu + lokalne paragony. */
async function status() {
  const pf = currentPoll();
  const program = programFor(connection, Keypair.generate());
  const poll = new PublicKey(pf.poll);
  const p = await program.account.poll.fetch(poll);
  const info = await connection.getAccountInfo(poll);
  const now = await chainNow(connection);
  const phase = pollPhase(p, now);
  const reserve = await connection.getMinimumBalanceForRentExemption(info!.data.length);
  const unrevealed = p.totalVotes.toNumber() - p.votesYes.toNumber() - p.votesNo.toNumber();

  console.log(`Glosowanie ${poll.toBase58()} (nr ${pf.pollId})`);
  console.log(`  faza:               ${PHASE_LABEL[phase].toUpperCase()}`);
  console.log(`  koniec glosowania:  ${formatTs(p.votingEndsAt.toNumber())} (${relativeTime(p.votingEndsAt.toNumber(), now)})`);
  console.log(`  koniec ujawniania:  ${formatTs(p.revealEndsAt.toNumber())} (${relativeTime(p.revealEndsAt.toNumber(), now)})`);
  console.log(`  reczne konczenie:   ${p.manualClose ? "tak" : "nie"}`);
  console.log(`  oddane glosy:       ${p.totalVotes.toString()} / ${pf.voters.length} zarejestrowanych`);
  if (phase === "voting") {
    console.log(`  wynik:              tajny do konca glosowania (na lancuchu tylko commitmenty)`);
  } else {
    console.log(`  wynik:              ZA ${p.votesYes.toString()}, PRZECIW ${p.votesNo.toString()}, ` +
      `nieujawnione ${unrevealed}${phase === "finalized" ? " (OSTATECZNY)" : ""}`);
  }
  console.log(`  ${phase === "finalized" ? "saldo konta (rent):" : "depozyt pozostaly: "} ` +
    `${sol(phase === "finalized" ? info!.lamports : info!.lamports - reserve)}`);

  console.log(`\n  Paragony (lokalne — w rzeczywistosci kazdy wyborca widzi tylko swoj):`);
  for (const v of pf.voters) {
    const r = loadReceipt(pf.poll, receiptDir(v.name));
    const state = !r?.castSignature ? "nie glosowal(a)"
      : r.revealSignature ? `glos oddany, ujawniony (${r.vote === 1 ? "ZA" : "PRZECIW"})`
      : `glos oddany, NIEUJAWNIONY${(() => { const m = revealReminder(r, now); return m ? ` — ${m}` : ""; })()}`;
    console.log(`    ${v.name.padEnd(12)} ${state}`);
  }
}

// ============================================================
// Wejscie
// ============================================================

const HELP = `Komendy:
  organizer-new                     portfel organizatora
  voter-new <imie>                  tozsamosc wyborcy (lokalnie)
  init [--auto] [--voting 15m] [--reveal 15m]
                                    nowe glosowanie (domyslnie z recznym konczeniem faz)
  vote <imie> <0|1>                 glos przez relayera (+ paragon z saltem)
  end-voting                        organizator konczy glosowanie (manual_close)
  reveal <imie> | reveal --all      ujawnienie z paragonu przez relayera
  end-reveal                        organizator konczy ujawnianie (manual_close)
  finalize                          wynik ostateczny, zwrot pieniedzy organizatorowi
  cleanup                           zamkniecie kont nullifierow, rent do organizatora
  status                            stan glosowania`;

const [cmd, ...args] = process.argv.slice(2);
const need = (v: string | undefined, msg: string) => v ?? (() => { throw new Error(msg); })();

const commands: Record<string, () => Promise<void>> = {
  "organizer-new": organizerNew,
  "voter-new": () => voterNew(need(args[0], "Podaj imie wyborcy")),
  init: () => init(args),
  vote: () => vote(need(args[0], "Podaj imie wyborcy"), need(args[1], "Podaj glos 0 albo 1")),
  "end-voting": () => endPhase("voting"),
  reveal: () => reveal(need(args[0], "Podaj imie wyborcy albo --all")),
  "end-reveal": () => endPhase("reveal"),
  finalize,
  cleanup,
  status,
};

(commands[cmd] ?? (async () => console.log(HELP)))()
  .catch((e) => {
    console.error("Blad:", errorReason(e));
    process.exitCode = 1;
  })
  .finally(terminateSnarkjs);
