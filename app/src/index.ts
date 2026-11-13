/**
 * app/src/index.ts
 * Glowny punkt wejscia aplikacji klienckiej (CLI/Node demo).
 *
 * Demonstracja pelnego przeplywu:
 *   1. Lacz sie z Solana (localnet / devnet)
 *   2. Inicjalizuj glosowanie
 *   3. Zarejestruj wyborce w Merkle tree
 *   4. Generuj ZK proof (wymaga skompilowanego circuit)
 *   5. Wyslij transakcje cast_vote
 *   6. Zamknij glosowanie i odczytaj wyniki
 *
 * Uruchomienie:
 *   npx ts-node app/src/index.ts
 */

import * as anchor from "@coral-xyz/anchor";
import { Connection, Keypair, LAMPORTS_PER_SOL, PublicKey } from "@solana/web3.js";
import * as fs from "fs";
import * as path from "path";
import * as crypto from "crypto";
import { SimpleMerkleTree, generateVoteProof } from "../../scripts/generate-proof";

// ============================================================
// Konfiguracja
// ============================================================

const CLUSTER      = process.env.CLUSTER || "http://127.0.0.1:8899";
const PROGRAM_ID   = new PublicKey("VoT1ngXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX");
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

function sleep(ms: number) {
  return new Promise(resolve => setTimeout(resolve, ms));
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

  // Ladowanie IDL
  const idlPath = path.join(__dirname, "../../target/idl/voting_zk.json");
  if (!fs.existsSync(idlPath)) {
    throw new Error(
      "Brak IDL. Uruchom najpierw: anchor build"
    );
  }
  const idl = JSON.parse(fs.readFileSync(idlPath, "utf8"));
  const program = new anchor.Program(idl, PROGRAM_ID, provider);

  // 3. Budowanie Merkle tree z lista wyborcow
  console.log("--- Krok 1: Rejestracja wyborcow ---");
  const tree         = new SimpleMerkleTree(20);
  const voterPrivKey = BigInt("0x" + crypto.randomBytes(31).toString("hex"));
  const voterIndex   = tree.addLeaf(voterPrivKey);
  console.log(`Wyborca zarejestrowany (index ${voterIndex})`);

  // Dodaj 9 dodatkowych wyborcow (symulacja)
  for (let i = 0; i < 9; i++) {
    tree.addLeaf(BigInt("0x" + crypto.randomBytes(31).toString("hex")));
  }

  const root = tree.getRoot();
  console.log(`Merkle root: 0x${root.toString(16).slice(0, 16)}...\n`);

  // 4. Inicjalizacja Poll
  console.log("--- Krok 2: Inicjalizacja glosowania ---");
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

  // 5. Generowanie ZK proof i glosowanie
  console.log("--- Krok 3: Generowanie ZK proof ---");

  const { path: merklePath, indices: merkleIndices } =
    tree.getMerklePath(voterIndex);
  const salt   = BigInt("0x" + crypto.randomBytes(31).toString("hex"));
  const voteId = BigInt("0x" + pollPda.toBuffer().toString("hex").slice(0, 14));

  let proofData: { proofBytes: Uint8Array; nullifier: Uint8Array; merkleRoot: Uint8Array; voteCommitment: Uint8Array } | null = null;

  try {
    proofData = await generateVoteProof({
      priv_key:       voterPrivKey.toString(),
      vote:           "1",
      salt:           salt.toString(),
      merkle_path:    merklePath.map(p => p.toString()),
      merkle_indices: merkleIndices.map(i => i.toString()),
      merkle_root:    root.toString(),
      vote_id:        voteId.toString(),
    });
    console.log("ZK proof wygenerowany pomyslnie.");
  } catch (e: any) {
    console.log(`Proof pominieto (brak skompilowanego circuit): ${e.message}`);
    console.log("Uzyj: bash circuits/setup-circuit.sh zeby skonfigurowac circuit.\n");
  }

  if (proofData) {
    console.log("\n--- Krok 4: Wysylanie transakcji cast_vote ---");
    const [nullifierPda] = PublicKey.findProgramAddressSync(
      [Buffer.from("nullifier"), pollPda.toBuffer(), proofData.nullifier],
      PROGRAM_ID
    );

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
  console.log("\n--- Krok 5: Stan glosowania ---");
  const pollData = await program.account.poll.fetch(pollPda);
  console.log(`  is_open:     ${pollData.isOpen}`);
  console.log(`  total_votes: ${pollData.totalVotes.toString()}`);
  console.log(`  merkle_root: 0x${Buffer.from(pollData.merkleRoot as number[]).toString("hex").slice(0, 16)}...`);

  // 7. Zamkniecie
  console.log("\n--- Krok 6: Zamkniecie glosowania ---");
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
