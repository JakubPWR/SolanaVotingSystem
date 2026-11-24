/**
 * manual-poll.ts — reczne przeprowadzenie glosowania krok po kroku.
 *
 * Kazda komenda odpowiada jednej roli. Pliki rol trafiaja do folderu manual/
 * (jest w .gitignore, bo sa tam klucze prywatne):
 *
 *   manual/organizer.wallet.json   portfel organizatora (Solana)
 *   manual/<imie>.wallet.json      portfel wyborcy (Solana) — podpisuje i oplaca cast_vote
 *   manual/<imie>.secret.json      priv_key wyborcy (ZK) — NIGDY nie trafia do organizatora
 *   manual/<imie>.leaf.json        lisc = Poseidon(priv_key) — jedyne, co dostaje organizator
 *   manual/<imie>.ballot.json      oddany glos + salt — wyborca publikuje go po zamknieciu
 *   manual/poll.json               adres glosowania + publiczna lista lisci
 *
 * Przeplyw:
 *   npx ts-node scripts/manual-poll.ts organizer-new
 *   npx ts-node scripts/manual-poll.ts voter-new alicja      (i tak dla kazdego wyborcy)
 *   npx ts-node scripts/manual-poll.ts init
 *   npx ts-node scripts/manual-poll.ts vote alicja 1
 *   npx ts-node scripts/manual-poll.ts status
 *   npx ts-node scripts/manual-poll.ts close
 *   npx ts-node scripts/manual-poll.ts tally
 *
 * Siec wybierasz zmienna CLUSTER (domyslnie localnet):
 *   CLUSTER=https://api.devnet.solana.com npx ts-node scripts/manual-poll.ts ...
 */

import * as anchor from "@coral-xyz/anchor";
import {
  ComputeBudgetProgram, Connection, Keypair, LAMPORTS_PER_SOL, PublicKey, SystemProgram,
} from "@solana/web3.js";
import * as fs from "fs";
import * as path from "path";
import { MerkleTree, TREE_LEVELS, generateVoteProof } from "./generate-proof";
import { getPoseidonHasher } from "./poseidon";
import { createVoterIdentity, generatePrivKey, buildPathLocally } from "./voter";

const CLUSTER = process.env.CLUSTER || "http://127.0.0.1:8899";
const DIR = path.join(__dirname, "..", "manual");
const IDL_PATH = path.join(__dirname, "..", "target", "idl", "voting_zk.json");

// ============================================================
// Pliki
// ============================================================

const file = (name: string) => path.join(DIR, name);

function writeJson(name: string, data: unknown) {
  fs.mkdirSync(DIR, { recursive: true });
  fs.writeFileSync(file(name), JSON.stringify(data, null, 2));
}

function readJson<T>(name: string): T {
  if (!fs.existsSync(file(name))) throw new Error(`Brak pliku manual/${name}`);
  return JSON.parse(fs.readFileSync(file(name), "utf8"));
}

function saveKeypair(name: string): Keypair {
  if (fs.existsSync(file(name))) throw new Error(`manual/${name} juz istnieje`);
  const kp = Keypair.generate();
  writeJson(name, Array.from(kp.secretKey));
  return kp;
}

function loadKeypair(name: string): Keypair {
  return Keypair.fromSecretKey(Uint8Array.from(readJson<number[]>(name)));
}

// ============================================================
// Solana / Anchor
// ============================================================

const connection = new Connection(CLUSTER, "confirmed");

/** Program, w ktorym transakcje podpisuje i oplaca podany portfel. */
function programFor(signer: Keypair): anchor.Program {
  if (!fs.existsSync(IDL_PATH)) throw new Error("Brak IDL. Uruchom: anchor build");
  const idl = JSON.parse(fs.readFileSync(IDL_PATH, "utf8"));
  const provider = new anchor.AnchorProvider(connection, new anchor.Wallet(signer), {
    commitment: "confirmed",
  });
  return new anchor.Program(idl as anchor.Idl, provider);
}

async function fund(pubkey: PublicKey) {
  const balance = await connection.getBalance(pubkey);
  if (balance >= LAMPORTS_PER_SOL) return;
  const sig = await connection.requestAirdrop(pubkey, 2 * LAMPORTS_PER_SOL);
  await connection.confirmTransaction(sig, "confirmed");
}

function pollPdaFor(program: anchor.Program, authority: PublicKey): PublicKey {
  return PublicKey.findProgramAddressSync(
    [Buffer.from("poll"), authority.toBuffer()],
    program.programId
  )[0];
}

/** To samo co w index.ts i vk.rs: pierwsze 7 bajtow adresu Poll jako liczba. */
function voteIdFor(poll: PublicKey): bigint {
  return BigInt("0x" + poll.toBuffer().toString("hex").slice(0, 14));
}

const toBytes32 = (x: bigint) => Array.from(Buffer.from(x.toString(16).padStart(64, "0"), "hex"));
const fromBytes = (b: number[]) => BigInt("0x" + Buffer.from(b).toString("hex"));
const short = (x: bigint) => "0x" + x.toString(16).padStart(64, "0").slice(0, 12) + "...";

interface PollFile { poll: string; authority: string; leaves: string[] }
interface LeafFile { leaf: string }
interface SecretFile { privKey: string }
interface BallotFile { vote: string; salt: string; signature: string }

// ============================================================
// Komendy
// ============================================================

/** ORGANIZATOR: tworzy swoj portfel. */
async function organizerNew() {
  const kp = saveKeypair("organizer.wallet.json");
  await fund(kp.publicKey);
  console.log(`Organizator: ${kp.publicKey.toBase58()}`);
}

/** WYBORCA: tworzy tozsamosc ZK (lokalnie) i portfel do wyslania glosu. */
async function voterNew(name: string) {
  const hash = await getPoseidonHasher();
  const id = createVoterIdentity(hash);
  writeJson(`${name}.secret.json`, { privKey: id.privKey.toString() });
  writeJson(`${name}.leaf.json`, { leaf: id.leaf.toString() });
  const kp = saveKeypair(`${name}.wallet.json`);
  await fund(kp.publicKey);
  console.log(`Wyborca ${name}`);
  console.log(`  portfel: ${kp.publicKey.toBase58()}`);
  console.log(`  lisc (do organizatora): ${short(id.leaf)}`);
  console.log(`  priv_key zostaje w manual/${name}.secret.json`);
}

/** ORGANIZATOR: zbiera TYLKO liscie, buduje drzewo, otwiera glosowanie. */
async function init() {
  const organizer = loadKeypair("organizer.wallet.json");
  const program = programFor(organizer);
  const hash = await getPoseidonHasher();

  const leafFiles = fs.readdirSync(DIR).filter((f) => f.endsWith(".leaf.json")).sort();
  if (leafFiles.length === 0) throw new Error("Brak wyborcow. Uruchom najpierw voter-new <imie>");
  const leaves = leafFiles.map((f) => BigInt(readJson<LeafFile>(f).leaf));

  const tree = MerkleTree.fromLeaves(TREE_LEVELS, hash, leaves);
  const poll = pollPdaFor(program, organizer.publicKey);

  const sig = await program.methods
    .initializePoll(toBytes32(tree.getRoot()))
    .accountsStrict({ authority: organizer.publicKey, poll, systemProgram: SystemProgram.programId })
    .rpc();

  writeJson("poll.json", {
    poll: poll.toBase58(),
    authority: organizer.publicKey.toBase58(),
    leaves: leaves.map(String),
  } satisfies PollFile);

  console.log(`Glosowanie otwarte: ${poll.toBase58()}`);
  console.log(`Wyborcow w drzewie: ${leaves.length} (${leafFiles.join(", ")})`);
  console.log(`Merkle root: ${short(tree.getRoot())}`);
  console.log(`Transakcja: ${sig}`);
}

/** WYBORCA: buduje sciezke z publicznej listy lisci, generuje dowod i glosuje swoim portfelem. */
async function vote(name: string, choice: string) {
  if (choice !== "0" && choice !== "1") throw new Error("Glos musi byc 0 (przeciw) albo 1 (za)");

  const wallet = loadKeypair(`${name}.wallet.json`);
  const program = programFor(wallet);
  const hash = await getPoseidonHasher();
  const pollFile = readJson<PollFile>("poll.json");
  const poll = new PublicKey(pollFile.poll);

  const privKey = BigInt(readJson<SecretFile>(`${name}.secret.json`).privKey);
  const leaf = BigInt(readJson<LeafFile>(`${name}.leaf.json`).leaf);

  // Root bierzemy z lancucha — to on jest zrodlem prawdy, nie plik od organizatora
  const onChain: any = await program.account.poll.fetch(poll);
  const root = fromBytes(onChain.merkleRoot);
  const { path: merklePath, indices } =
    buildPathLocally({ privKey, leaf }, pollFile.leaves.map(BigInt), TREE_LEVELS, hash, root);

  const salt = generatePrivKey();
  const proof = await generateVoteProof({
    priv_key: privKey.toString(),
    vote: choice,
    salt: salt.toString(),
    merkle_path: merklePath.map(String),
    merkle_indices: indices.map(String),
    merkle_root: root.toString(),
    vote_id: voteIdFor(poll).toString(),
  });

  const nullifierAccount = PublicKey.findProgramAddressSync(
    [Buffer.from("nullifier"), poll.toBuffer(), Buffer.from(proof.nullifier)],
    program.programId
  )[0];

  const sig = await program.methods
    .castVote(
      Array.from(proof.proofBytes),
      Array.from(proof.nullifier),
      toBytes32(root),
      Array.from(proof.voteCommitment)
    )
    .accountsStrict({ voter: wallet.publicKey, poll, nullifierAccount, systemProgram: SystemProgram.programId })
    .preInstructions([ComputeBudgetProgram.setComputeUnitLimit({ units: 400_000 })])
    .rpc();

  // Glos i salt zostaja u wyborcy; publikuje je dopiero po zamknieciu (komenda tally)
  writeJson(`${name}.ballot.json`, { vote: choice, salt: salt.toString(), signature: sig } satisfies BallotFile);

  console.log(`${name} zaglosowal(a). Transakcja: ${sig}`);
  console.log(`  nullifier:  0x${Buffer.from(proof.nullifier).toString("hex").slice(0, 12)}...`);
  console.log(`  commitment: 0x${Buffer.from(proof.voteCommitment).toString("hex").slice(0, 12)}...`);
}

/** KAZDY: podglad stanu glosowania na lancuchu. */
async function status() {
  const program = programFor(Keypair.generate()); // odczyt nie wymaga podpisu
  const poll = new PublicKey(readJson<PollFile>("poll.json").poll);
  const p: any = await program.account.poll.fetch(poll);
  console.log(`Glosowanie: ${poll.toBase58()}`);
  console.log(`  otwarte:      ${p.isOpen}`);
  console.log(`  oddane glosy: ${p.totalVotes.toString()}`);
  console.log(`  merkle_root:  ${short(fromBytes(p.merkleRoot))}`);
  (p.voteCommitments as number[][]).forEach((c, i) =>
    console.log(`  commitment[${i}]: ${short(fromBytes(c))}`)
  );
}

/** ORGANIZATOR: zamyka glosowanie. */
async function close() {
  const organizer = loadKeypair("organizer.wallet.json");
  const program = programFor(organizer);
  const poll = new PublicKey(readJson<PollFile>("poll.json").poll);
  const sig = await program.methods
    .closePoll()
    .accountsStrict({ authority: organizer.publicKey, poll })
    .rpc();
  console.log(`Glosowanie zamkniete. Transakcja: ${sig}`);
}

/**
 * KAZDY: zlicza wynik poza lancuchem.
 * Wyborcy publikuja (glos, salt); kazdy moze sprawdzic, ze Poseidon(glos, salt)
 * jest jednym z commitmentow zapisanych on-chain. Glos, ktory nie pasuje, jest odrzucany.
 */
async function tally() {
  const program = programFor(Keypair.generate());
  const hash = await getPoseidonHasher();
  const poll = new PublicKey(readJson<PollFile>("poll.json").poll);
  const p: any = await program.account.poll.fetch(poll);
  if (p.isOpen) throw new Error("Glosowanie jest otwarte. Najpierw: close");

  const onChain = new Set((p.voteCommitments as number[][]).map((c) => fromBytes(c).toString()));
  const used = new Set<string>();
  let za = 0, przeciw = 0, odrzucone = 0;

  for (const f of fs.readdirSync(DIR).filter((f) => f.endsWith(".ballot.json")).sort()) {
    const b = readJson<BallotFile>(f);
    const commitment = hash([BigInt(b.vote), BigInt(b.salt)]).toString();
    const ok = onChain.has(commitment) && !used.has(commitment);
    if (ok) {
      used.add(commitment);
      b.vote === "1" ? za++ : przeciw++;
    } else {
      odrzucone++;
    }
    console.log(`  ${f.replace(".ballot.json", "")}: glos ${b.vote} → ${ok ? "pasuje do commitmentu" : "ODRZUCONY"}`);
  }

  const nieujawnione = onChain.size - used.size;
  console.log(`\nWynik: ZA ${za}, PRZECIW ${przeciw}`);
  console.log(`Oddanych glosow on-chain: ${p.totalVotes.toString()}, nieujawnionych: ${nieujawnione}, odrzuconych: ${odrzucone}`);
}

// ============================================================
// Wejscie
// ============================================================

const [cmd, ...args] = process.argv.slice(2);
const commands: Record<string, () => Promise<void>> = {
  "organizer-new": organizerNew,
  "voter-new": () => voterNew(args[0] ?? fail("Podaj imie wyborcy")),
  init,
  vote: () => vote(args[0] ?? fail("Podaj imie wyborcy"), args[1] ?? fail("Podaj glos 0 albo 1")),
  status,
  close,
  tally,
};

function fail(msg: string): never {
  throw new Error(msg);
}

(commands[cmd] ?? (async () => {
  console.log("Komendy: organizer-new | voter-new <imie> | init | vote <imie> <0|1> | status | close | tally");
}))().catch((e) => {
  console.error("Blad:", e.message ?? e);
  process.exit(1);
});
