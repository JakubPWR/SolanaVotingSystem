/**
 * app/src/index.ts
 * Glowny punkt wejscia aplikacji klienckiej (CLI/Node demo).
 *
 * Demo symuluje DWIE role, ktore w prawdziwym systemie dzialaja na roznych maszynach:
 *
 *   WYBORCA (jego urzadzenie)            ORGANIZATOR
 *   ─────────────────────────            ───────────
 *   1. losuje priv_key (zostaje u niego)
 *   2. leaf = Poseidon(priv_key)  ──────▶ 3. zbiera TYLKO liscie
 *                                        4. buduje drzewo, initialize_poll(root)
 *   5. pobiera publiczna liste lisci ◀──
 *      i sam liczy swoja sciezke
 *   6. generuje ZK proof, cast_vote
 *                                        7. close_poll
 *
 * Organizator nigdy nie widzi priv_key, wiec nie policzy nullifierow
 * i nie powiaze glosow z osobami.
 *
 * Uruchomienie:
 *   npx ts-node app/src/index.ts
 */

import * as anchor from "@coral-xyz/anchor";
import { Connection, Keypair, LAMPORTS_PER_SOL, PublicKey } from "@solana/web3.js";
import * as fs from "fs";
import * as path from "path";
import { MerkleTree, generateVoteProof, TREE_LEVELS } from "../../scripts/generate-proof";
import { getPoseidonHasher } from "../../scripts/poseidon";
import { createVoterIdentity, generatePrivKey, buildPathLocally } from "../../scripts/voter";

// ============================================================
// Konfiguracja
// ============================================================

const CLUSTER      = process.env.CLUSTER || "http://127.0.0.1:8899";
const PROGRAM_ID   = new PublicKey("77a9TuzmmD3LcGZejz6YZ2N3SEskn7z97dHUcWvZjhk6"); // = declare_id! (anchor keys sync)
const WALLET_PATH  = process.env.WALLET || path.join(
  process.env.HOME!, ".config", "solana", "id.json"
);

// ============================================================
// Pomocnicze funkcje
// ============================================================

function loadKeypair(filePath: string): Keypair {
  const raw = JSON.parse(fs.readFileSync(filePath, "utf8"));
  return Keypair.fromSecretKey(Uint8Array.from(raw));
}

async function airdropIfNeeded(
  connection: Connection,
  pubkey:     PublicKey,
  minLamports = 1 * LAMPORTS_PER_SOL
) {
  const balance = await connection.getBalance(pubkey);
  if (balance < minLamports) {
    console.log(`  Airdrop 2 SOL dla ${pubkey.toBase58().slice(0, 8)}...`);
    const sig = await connection.requestAirdrop(pubkey, 2 * LAMPORTS_PER_SOL);
    await connection.confirmTransaction(sig);
  }
}

function bytesToBigInt(bytes: number[]): bigint {
  return BigInt("0x" + Buffer.from(bytes).toString("hex"));
}

// ============================================================
// Glowny przeplyw
// ============================================================

async function main() {
  console.log("==========================================");
  console.log(" Solana ZK Voting — Demo CLI");
  console.log("==========================================\n");

  // 1. Polaczenie
  const connection = new Connection(CLUSTER, "confirmed");
  const wallet     = loadKeypair(WALLET_PATH);
  console.log(`Portfel:  ${wallet.publicKey.toBase58()}`);
  console.log(`Klaster:  ${CLUSTER}\n`);

  await airdropIfNeeded(connection, wallet.publicKey);

  // 2. Anchor provider
  const provider = new anchor.AnchorProvider(
    connection,
    new anchor.Wallet(wallet),
    { commitment: "confirmed" }
  );
  anchor.setProvider(provider);

  const idlPath = path.join(__dirname, "../../target/idl/voting_zk.json");
  if (!fs.existsSync(idlPath)) {
    throw new Error("Brak IDL. Uruchom najpierw: anchor build");
  }
  const idl = JSON.parse(fs.readFileSync(idlPath, "utf8"));
  const program = new anchor.Program(idl, PROGRAM_ID, provider);

  // Poseidon — ta sama funkcja co w obwodzie, wspolna dla obu rol
  const hash = await getPoseidonHasher();

  // ==========================================================
  // ROLA: WYBORCA — rejestracja (na urzadzeniu wyborcy)
  // ==========================================================
  console.log("--- Krok 1: Wyborca tworzy tozsamosc lokalnie ---");
  const me = createVoterIdentity(hash);
  // me.privKey zostaje TUTAJ. Do organizatora idzie wylacznie me.leaf.
  console.log(`Lisc wyslany do organizatora: 0x${me.leaf.toString(16).slice(0, 16)}...`);

  // Pozostali wyborcy robia to samo u siebie. Symulacja: bierzemy tylko ich liscie,
  // ich klucze prywatne nie sa nigdzie zapisywane.
  const otherLeaves = Array.from({ length: 9 }, () => createVoterIdentity(hash).leaf);

  // ==========================================================
  // ROLA: ORGANIZATOR — zbiera liscie, buduje drzewo, otwiera glosowanie
  // ==========================================================
  console.log("\n--- Krok 2: Organizator buduje drzewo z samych lisci ---");
  const registeredLeaves: bigint[] = [me.leaf, ...otherLeaves]; // jedyne dane organizatora
  const organizerTree = MerkleTree.fromLeaves(TREE_LEVELS, hash, registeredLeaves);
  const root = organizerTree.getRoot();
  console.log(`Zarejestrowanych lisci: ${registeredLeaves.length}`);
  console.log(`Merkle root: 0x${root.toString(16).slice(0, 16)}...\n`);

  console.log("--- Krok 3: Inicjalizacja glosowania ---");
  const [pollPda] = PublicKey.findProgramAddressSync(
    [Buffer.from("poll"), wallet.publicKey.toBuffer()],
    PROGRAM_ID
  );

  const merkleRootBytes = Array.from(
    Buffer.from(root.toString(16).padStart(64, "0"), "hex")
  ) as number[];

  try {
    const initSig = await program.methods
      .initializePoll(merkleRootBytes)
      .accounts({
        authority:     wallet.publicKey,
        poll:          pollPda,
        systemProgram: anchor.web3.SystemProgram.programId,
      })
      .rpc();
    console.log(`Poll zainicjalizowany: ${pollPda.toBase58()}`);
    console.log(`Transakcja: ${initSig}\n`);
  } catch (e: any) {
    if (e.message.includes("already in use")) {
      console.log(`Poll juz istnieje: ${pollPda.toBase58()}\n`);
    } else {
      throw e;
    }
  }

  // Organizator publikuje liste lisci (sa jawne — to hashe, nie klucze).
  // W demo przekazujemy ja w pamieci; w produkcji: plik/IPFS/event on-chain.
  const publishedLeaves = [...registeredLeaves];

  // ==========================================================
  // ROLA: WYBORCA — glosowanie
  // ==========================================================
  console.log("--- Krok 4: Wyborca odbudowuje drzewo i generuje ZK proof ---");

  // Root bierzemy z lancucha, nie od organizatora — to on jest zrodlem prawdy
  const pollOnChain = await program.account.poll.fetch(pollPda);
  const onChainRoot = bytesToBigInt(pollOnChain.merkleRoot as number[]);

  const { path: merklePath, indices: merkleIndices } =
    buildPathLocally(me, publishedLeaves, TREE_LEVELS, hash, onChainRoot);

  const salt   = generatePrivKey();
  const voteId = BigInt("0x" + pollPda.toBuffer().toString("hex").slice(0, 14));

  let proofData: Awaited<ReturnType<typeof generateVoteProof>> | null = null;

  try {
    proofData = await generateVoteProof({
      priv_key:       me.privKey.toString(),
      vote:           "1",
      salt:           salt.toString(),
      merkle_path:    merklePath.map(p => p.toString()),
      merkle_indices: merkleIndices.map(i => i.toString()),
      merkle_root:    onChainRoot.toString(),
      vote_id:        voteId.toString(),
    });
    console.log("ZK proof wygenerowany pomyslnie.");
  } catch (e: any) {
    console.log(`Proof pominieto (brak skompilowanego circuit): ${e.message}`);
    console.log("Uzyj: bash circuits/setup-circuit.sh zeby skonfigurowac circuit.\n");
  }

  if (proofData) {
    console.log("\n--- Krok 5: Wysylanie transakcji cast_vote ---");
    const [nullifierPda] = PublicKey.findProgramAddressSync(
      [Buffer.from("nullifier"), pollPda.toBuffer(), proofData.nullifier],
      PROGRAM_ID
    );

    // UWAGA: w demo glos podpisuje ten sam portfel co organizator.
    // W produkcji wyborca uzywa swiezego portfela albo relayera,
    // inaczej adres podpisujacego zdradza tozsamosc mimo ZK.
    const voteSig = await program.methods
      .castVote(
        Array.from(proofData.proofBytes),
        Array.from(proofData.nullifier),
        merkleRootBytes,
        Array.from(proofData.voteCommitment),
      )
      .accounts({
        voter:            wallet.publicKey,
        poll:             pollPda,
        nullifierAccount: nullifierPda,
        systemProgram:    anchor.web3.SystemProgram.programId,
      })
      .rpc();

    console.log(`Glos oddany! Transakcja: ${voteSig}`);
    console.log(`Nullifier:  0x${Buffer.from(proofData.nullifier).toString("hex").slice(0, 16)}...`);
    console.log(`Commitment: 0x${Buffer.from(proofData.voteCommitment).toString("hex").slice(0, 16)}...`);
  }

  // 6. Odczyt stanu
  console.log("\n--- Krok 6: Stan glosowania ---");
  const pollData = await program.account.poll.fetch(pollPda);
  console.log(`  is_open:     ${pollData.isOpen}`);
  console.log(`  total_votes: ${pollData.totalVotes.toString()}`);
  console.log(`  merkle_root: 0x${Buffer.from(pollData.merkleRoot as number[]).toString("hex").slice(0, 16)}...`);

  // 7. Zamkniecie (organizator)
  console.log("\n--- Krok 7: Zamkniecie glosowania ---");
  const closeSig = await program.methods
    .closePoll()
    .accounts({
      authority: wallet.publicKey,
      poll:      pollPda,
    })
    .rpc();
  console.log(`Glosowanie zamkniete. Transakcja: ${closeSig}`);

  const pollFinal = await program.account.poll.fetch(pollPda);
  console.log(`\nWynik: ${pollFinal.totalVotes.toString()} glosow zapisanych.`);
  console.log("Zawartosc commitmentow (odszyfrowanie wymaga reveal_vote):");
  (pollFinal.voteCommitments as number[][]).forEach((c, i) => {
    console.log(`  [${i}] 0x${Buffer.from(c).toString("hex").slice(0, 16)}...`);
  });

  console.log("\n==========================================");
  console.log(" Demo zakonczone pomyslnie.");
  console.log("==========================================");
}

main().catch(err => {
  console.error("\nBlad:", err.message ?? err);
  process.exit(1);
});
