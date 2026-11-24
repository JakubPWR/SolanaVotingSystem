/**
 * app/src/index.ts
 * Demo CLI calego przeplywu glosowania na lokalnym walidatorze.
 *
 * Demo symuluje TRZY role, ktore w prawdziwym systemie dzialaja na roznych maszynach:
 *
 *   WYBORCA (jego urzadzenie)          ORGANIZATOR                 RELAYER
 *   ─────────────────────────          ───────────                 ───────
 *   1. losuje priv_key (zostaje u niego)
 *   2. leaf = Poseidon(priv_key) ────▶ 3. zbiera TYLKO liscie,
 *                                         initialize_poll(root, depozyt)
 *   4. pobiera publiczna liste lisci ◀─
 *      i sam liczy swoja sciezke
 *   5. dowod ZK + PARAGON z saltem
 *      (zapisany przed wyslaniem)
 *   6. POST /relay ─────────────────────────────────────────────▶ cast_vote (placi relayer,
 *                                                                 zwrot z depozytu Poll)
 *                                      7. close_poll
 *   8. POST /reveal (salt z paragonu) ──────────────────────────▶ reveal_vote -> wynik
 *
 * Organizator nigdy nie widzi priv_key (nie policzy nullifierow), a portfel
 * wyborcy nie pojawia sie na lancuchu — ani przy glosie, ani przy ujawnieniu.
 *
 * Uruchomienie (lokalny walidator z wgranym programem, po `anchor build`):
 *   npm run demo
 * Zmienne srodowiskowe:
 *   CLUSTER          adres RPC (domyslnie http://127.0.0.1:8899)
 *   WALLET           portfel organizatora (domyslnie ~/.config/solana/id.json)
 *   POLL_ID          numer glosowania organizatora (domyslnie: biezacy czas w ms)
 *   RELAYER_URL      zewnetrzny relayer (`npm run relayer`); bez niej demo
 *                    uruchamia wlasnego relayera w tym procesie
 *   VOTE_RECEIPT_DIR katalog paragonow (domyslnie ~/.solana-voting-zk/receipts)
 */

import * as anchor from "@coral-xyz/anchor";
import { Connection, Keypair, LAMPORTS_PER_SOL, PublicKey } from "@solana/web3.js";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import type { VotingZk } from "../../target/types/voting_zk";
import { MerkleTree, generateVoteProof, hexToBytes32, TREE_LEVELS } from "../../scripts/generate-proof";
import { getPoseidonHasher } from "../../scripts/poseidon";
import { createVoterIdentity, generatePrivKey, buildPathLocally } from "../../scripts/voter";
import {
  createReceipt, defaultReceiptDir, loadReceipt, saveReceipt, updateReceipt,
} from "../../scripts/vote-receipt";
import { relayReveal, relayVote } from "../../scripts/relayer-client";
import { voteIdFromPoll } from "../../scripts/vote-id";
import { pollAddress } from "../../scripts/poll-address";
import { startRelayer, RunningRelayer } from "../../relayer/server";

// ============================================================
// Konfiguracja
// ============================================================

const CLUSTER     = process.env.CLUSTER || "http://127.0.0.1:8899";
const WALLET_PATH = process.env.WALLET || path.join(os.homedir(), ".config", "solana", "id.json");
const RECEIPT_DIR = defaultReceiptDir();

/** Musi sie zgadzac z NullifierAccount::LEN i TX_FEE_REFUND w programie. */
const NULLIFIER_ACCOUNT_LEN = 8 + 32 + 1;
const TX_FEE_REFUND         = 5_000;

// ============================================================
// Pomocnicze funkcje
// ============================================================

function loadKeypair(filePath: string): Keypair {
  const raw = JSON.parse(fs.readFileSync(filePath, "utf8"));
  return Keypair.fromSecretKey(Uint8Array.from(raw));
}

async function airdropIfNeeded(connection: Connection, pubkey: PublicKey, minSol = 1) {
  if ((await connection.getBalance(pubkey)) < minSol * LAMPORTS_PER_SOL) {
    const sig = await connection.requestAirdrop(pubkey, 2 * LAMPORTS_PER_SOL);
    await connection.confirmTransaction(sig, "confirmed");
  }
}

async function fundedKeypair(connection: Connection, sol = 2): Promise<Keypair> {
  const kp = Keypair.generate();
  const sig = await connection.requestAirdrop(kp.publicKey, sol * LAMPORTS_PER_SOL);
  await connection.confirmTransaction(sig, "confirmed");
  return kp;
}

function bytesToBigInt(bytes: number[]): bigint {
  return BigInt("0x" + Buffer.from(bytes).toString("hex"));
}

const short = (s: string) => s.slice(0, 16) + "...";

// ============================================================
// Glowny przeplyw
// ============================================================

async function main() {
  console.log("==========================================");
  console.log(" Solana ZK Voting — Demo CLI");
  console.log("==========================================\n");

  const connection = new Connection(CLUSTER, "confirmed");
  console.log(`Klaster: ${CLUSTER}`);

  const idlPath = path.join(__dirname, "../../target/idl/voting_zk.json");
  if (!fs.existsSync(idlPath)) {
    throw new Error("Brak IDL. Uruchom najpierw: anchor build");
  }
  const idl = JSON.parse(fs.readFileSync(idlPath, "utf8")) as VotingZk;
  console.log(`Program: ${idl.address}\n`);

  // Organizator: STALY portfel. Kazde uruchomienie to nowe glosowanie tego samego
  // organizatora — rozni je poll_id (Poll PDA = [b"poll", authority, poll_id]).
  const organizer = loadKeypair(WALLET_PATH);
  await airdropIfNeeded(connection, organizer.publicKey);
  const pollId = BigInt(process.env.POLL_ID ?? Date.now());
  console.log(`Organizator: ${organizer.publicKey.toBase58()} (glosowanie nr ${pollId})`);
  const provider = new anchor.AnchorProvider(
    connection,
    new anchor.Wallet(organizer),
    { commitment: "confirmed" }
  );
  anchor.setProvider(provider);
  // Anchor 0.30: adres programu pochodzi z IDL (pole `address`)
  const program = new anchor.Program<VotingZk>(idl, provider);

  // Relayer: zewnetrzny (RELAYER_URL) albo wlasny, w tym procesie
  let ownRelayer: RunningRelayer | null = null;
  let relayerUrl = process.env.RELAYER_URL;
  if (!relayerUrl) {
    ownRelayer = await startRelayer({
      connection,
      keypair: await fundedKeypair(connection),
      programId: program.programId,
    });
    relayerUrl = ownRelayer.url;
    console.log(`Relayer (w tym procesie): ${ownRelayer.publicKey.toBase58()} @ ${relayerUrl}\n`);
  } else {
    console.log(`Relayer: ${relayerUrl}\n`);
  }

  // Poseidon — ta sama funkcja co w obwodzie, wspolna dla wszystkich rol
  const hash = await getPoseidonHasher();

  try {
    // ==========================================================
    // ROLA: WYBORCA — rejestracja (na urzadzeniu wyborcy)
    // ==========================================================
    console.log("--- Krok 1: Wyborca tworzy tozsamosc lokalnie ---");
    const me = createVoterIdentity(hash);
    // me.privKey zostaje TUTAJ. Do organizatora idzie wylacznie me.leaf.
    console.log(`Lisc wyslany do organizatora: 0x${short(me.leaf.toString(16))}`);

    // Pozostali wyborcy robia to samo u siebie. Symulacja: bierzemy tylko ich liscie,
    // ich klucze prywatne nie sa nigdzie zapisywane.
    const otherLeaves = Array.from({ length: 9 }, () => createVoterIdentity(hash).leaf);

    // ==========================================================
    // ROLA: ORGANIZATOR — zbiera liscie, buduje drzewo, otwiera glosowanie z depozytem
    // ==========================================================
    console.log("\n--- Krok 2: Organizator buduje drzewo z samych lisci ---");
    const registeredLeaves: bigint[] = [me.leaf, ...otherLeaves]; // jedyne dane organizatora
    const root = MerkleTree.fromLeaves(TREE_LEVELS, hash, registeredLeaves).getRoot();
    const merkleRootBytes = Array.from(hexToBytes32(root));
    console.log(`Zarejestrowanych lisci: ${registeredLeaves.length}`);
    console.log(`Merkle root: 0x${short(root.toString(16))}`);

    console.log("\n--- Krok 3: Inicjalizacja glosowania z depozytem na koszty relayera ---");
    // Kazdy wyborca = cast_vote (rent nullifiera + oplata) + reveal_vote (oplata)
    const nullifierRent = await connection.getMinimumBalanceForRentExemption(NULLIFIER_ACCOUNT_LEN);
    const deposit = registeredLeaves.length * (nullifierRent + 2 * TX_FEE_REFUND);

    const pollPda = pollAddress(program.programId, organizer.publicKey, pollId);
    const initSig = await program.methods
      .initializePoll(new anchor.BN(pollId.toString()), merkleRootBytes, new anchor.BN(deposit))
      .accounts({ authority: organizer.publicKey, poll: pollPda } as any)
      .rpc();
    console.log(`Poll: ${pollPda.toBase58()}`);
    console.log(`Depozyt: ${deposit / LAMPORTS_PER_SOL} SOL`);
    console.log(`Transakcja: ${initSig}`);

    // Organizator publikuje liste lisci (sa jawne — to hashe, nie klucze).
    // W demo przekazujemy ja w pamieci; w produkcji: plik/IPFS/event on-chain.
    const publishedLeaves = [...registeredLeaves];

    // ==========================================================
    // ROLA: WYBORCA — glosowanie przez relayera
    // ==========================================================
    console.log("\n--- Krok 4: Wyborca odbudowuje drzewo i generuje ZK proof ---");

    // Root bierzemy z lancucha, nie od organizatora — to on jest zrodlem prawdy
    const pollOnChain = await program.account.poll.fetch(pollPda);
    const onChainRoot = bytesToBigInt(pollOnChain.merkleRoot as number[]);

    const { path: merklePath, indices: merkleIndices } =
      buildPathLocally(me, publishedLeaves, TREE_LEVELS, hash, onChainRoot);

    const vote = 1 as const;
    const salt = generatePrivKey();
    // vote_id wiaze dowod z TYM glosowaniem (= vk::vote_id_from_poll w programie)
    const voteId = voteIdFromPoll(pollPda);

    const proof = await generateVoteProof({
      priv_key:       me.privKey.toString(),
      vote:           "1",
      salt:           salt.toString(),
      merkle_path:    merklePath.map((p) => p.toString()),
      merkle_indices: merkleIndices.map((i) => i.toString()),
      merkle_root:    onChainRoot.toString(),
      vote_id:        voteId.toString(),
    });

    console.log("\n--- Krok 5: Paragon z saltem zapisany PRZED wyslaniem glosu ---");
    // Bez saltu glosu nie da sie ujawnic — jesli zapis sie nie uda, nie wysylamy glosu
    const receiptFile = saveReceipt(createReceipt(pollPda.toBase58(), vote, salt, proof), RECEIPT_DIR);
    console.log(`Paragon: ${receiptFile} (uprawnienia 0600, zawiera salt — chron go)`);

    console.log("\n--- Krok 6: Glos wysylany przez relayera ---");
    // Wyborca nie podpisuje niczego swoim portfelem — na lancuchu widac tylko relayera
    const voteSig = await relayVote(relayerUrl, pollPda, proof);
    updateReceipt(pollPda.toBase58(), { castSignature: voteSig }, RECEIPT_DIR);
    console.log(`Glos oddany! Transakcja: ${voteSig}`);
    console.log(`Nullifier:  0x${short(Buffer.from(proof.nullifier).toString("hex"))}`);
    console.log(`Commitment: 0x${short(Buffer.from(proof.voteCommitment).toString("hex"))}`);

    const afterVote = await program.account.poll.fetch(pollPda);
    console.log(`total_votes: ${afterVote.totalVotes.toString()}`);

    // ==========================================================
    // ROLA: ORGANIZATOR — zamkniecie
    // ==========================================================
    console.log("\n--- Krok 7: Organizator zamyka glosowanie ---");
    const closeSig = await program.methods
      .closePoll()
      .accounts({ authority: organizer.publicKey, poll: pollPda } as any)
      .rpc();
    console.log(`Glosowanie zamkniete. Transakcja: ${closeSig}`);

    // ==========================================================
    // ROLA: WYBORCA — ujawnienie glosu z paragonu, przez relayera
    // ==========================================================
    console.log("\n--- Krok 8: Wyborca ujawnia glos (salt z paragonu) przez relayera ---");
    const receipt = loadReceipt(pollPda.toBase58(), RECEIPT_DIR);
    if (!receipt) throw new Error("Brak paragonu — glosu nie da sie ujawnic");
    const revealSig = await relayReveal(relayerUrl, receipt);
    updateReceipt(pollPda.toBase58(), { revealSignature: revealSig }, RECEIPT_DIR);
    console.log(`Glos ujawniony. Transakcja: ${revealSig}`);

    // Wynik
    console.log("\n--- Wynik ---");
    const pollFinal = await program.account.poll.fetch(pollPda);
    console.log(`  oddane glosy:     ${pollFinal.totalVotes.toString()}`);
    console.log(`  za (ujawnione):   ${pollFinal.votesYes.toString()}`);
    console.log(`  przeciw:          ${pollFinal.votesNo.toString()}`);
    console.log(`  nieujawnione:     ${
      pollFinal.totalVotes.toNumber() - pollFinal.votesYes.toNumber() - pollFinal.votesNo.toNumber()
    }`);
    console.log(`  pozostaly depozyt: ${
      ((await connection.getBalance(pollPda)) -
        (await connection.getMinimumBalanceForRentExemption(
          (await connection.getAccountInfo(pollPda))!.data.length))) / LAMPORTS_PER_SOL
    } SOL`);

    console.log("\n==========================================");
    console.log(" Demo zakonczone pomyslnie.");
    console.log("==========================================");
  } finally {
    await ownRelayer?.close();
    // snarkjs trzyma workery krzywej BN128 — bez tego proces sie nie zakonczy
    const curve = (globalThis as any).curve_bn128;
    if (curve) await curve.terminate();
  }
}

main().catch((err) => {
  console.error("\nBlad:", err.message ?? err);
  process.exit(1);
});
