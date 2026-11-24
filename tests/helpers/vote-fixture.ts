/**
 * vote-fixture.ts — wspolne przygotowanie danych do testow z prawdziwym dowodem:
 * organizator otwiera glosowanie (z depozytem), wyborca generuje dowod.
 */

import * as anchor from "@coral-xyz/anchor";
import { Program } from "@coral-xyz/anchor";
import { VotingZk } from "../../target/types/voting_zk";
import { MerkleTree, generateVoteProof, hexToBytes32, TREE_LEVELS, VoteProof } from "../../scripts/generate-proof";
import { getPoseidonHasher } from "../../scripts/poseidon";
import { createVoterIdentity, generatePrivKey, buildPathLocally } from "../../scripts/voter";

export const NULLIFIER_ACCOUNT_LEN = 8 + 32 + 1; // = NullifierAccount::LEN
export const TX_FEE = 5_000;                     // = TX_FEE_REFUND w programie (zwrot za 1 podpis)

/** Rzeczywista oplata pobrana za transakcje (na lokalnym walidatorze nie zawsze 5000). */
export async function txFee(connection: anchor.web3.Connection, signature: string): Promise<number> {
  const tx = await connection.getTransaction(signature, {
    commitment: "confirmed",
    maxSupportedTransactionVersion: 0,
  });
  if (!tx?.meta) throw new Error(`Brak transakcji ${signature}`);
  return tx.meta.fee;
}

export async function fundedKeypair(
  connection: anchor.web3.Connection,
  sol = 2
): Promise<anchor.web3.Keypair> {
  const kp = anchor.web3.Keypair.generate();
  const sig = await connection.requestAirdrop(kp.publicKey, sol * anchor.web3.LAMPORTS_PER_SOL);
  await connection.confirmTransaction(sig, "confirmed");
  return kp;
}

/** Pelny zwrot za jeden glos wyplacany przez program: rent nullifiera + TX_FEE_REFUND. */
export async function refundPerVote(connection: anchor.web3.Connection): Promise<number> {
  return (await connection.getMinimumBalanceForRentExemption(NULLIFIER_ACCOUNT_LEN)) + TX_FEE;
}

export interface PollWithVote {
  pollPda: anchor.web3.PublicKey;
  rootBytes: number[];
  proof: VoteProof;
  nullifierPda: anchor.web3.PublicKey;
}

/**
 * Organizator (nowy portfel — Poll PDA = [poll, authority]) otwiera glosowanie
 * z depozytem `depositLamports`, a wyborca spoza jakichkolwiek portfeli generuje dowod.
 */
export async function openPollAndProve(
  program: Program<VotingZk>,
  depositLamports: number
): Promise<PollWithVote> {
  const connection = program.provider.connection;
  const organizer = await fundedKeypair(connection);
  const hash = await getPoseidonHasher();

  const me = createVoterIdentity(hash);
  const leaves = [
    ...Array.from({ length: 3 }, () => createVoterIdentity(hash).leaf),
    me.leaf, // nie na indeksie 0 — sciezka ma mieszane bity kierunku
    ...Array.from({ length: 4 }, () => createVoterIdentity(hash).leaf),
  ];
  const root = MerkleTree.fromLeaves(TREE_LEVELS, hash, leaves).getRoot();
  const rootBytes = Array.from(hexToBytes32(root));

  const [pollPda] = anchor.web3.PublicKey.findProgramAddressSync(
    [Buffer.from("poll"), organizer.publicKey.toBuffer()],
    program.programId
  );

  await program.methods
    .initializePoll(rootBytes, new anchor.BN(depositLamports))
    .accounts({
      authority:     organizer.publicKey,
      poll:          pollPda,
      systemProgram: anchor.web3.SystemProgram.programId,
    } as any)
    .signers([organizer])
    .rpc();

  const { path: merklePath, indices } = buildPathLocally(me, leaves, TREE_LEVELS, hash, root);
  const voteId = BigInt("0x" + pollPda.toBuffer().toString("hex").slice(0, 14));

  const proof = await generateVoteProof({
    priv_key:       me.privKey.toString(),
    vote:           "1",
    salt:           generatePrivKey().toString(),
    merkle_path:    merklePath.map((p) => p.toString()),
    merkle_indices: indices.map((i) => i.toString()),
    merkle_root:    root.toString(),
    vote_id:        voteId.toString(),
  });

  const [nullifierPda] = anchor.web3.PublicKey.findProgramAddressSync(
    [Buffer.from("nullifier"), pollPda.toBuffer(), Buffer.from(proof.nullifier)],
    program.programId
  );

  return { pollPda, rootBytes, proof, nullifierPda };
}

/** snarkjs trzyma workery krzywej BN128 — bez tego mocha nie konczy procesu. */
export async function terminateSnarkjs() {
  const curve = (globalThis as any).curve_bn128;
  if (curve) await curve.terminate();
}
