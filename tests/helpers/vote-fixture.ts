/**
 * vote-fixture.ts — wspolne przygotowanie danych do testow z prawdziwym dowodem:
 * organizator otwiera glosowanie (z depozytem), wyborca generuje dowod.
 */

import * as anchor from "@coral-xyz/anchor";
import { Program } from "@coral-xyz/anchor";
import { VotingZk } from "../../target/types/voting_zk";
import { MerkleTree, generateVoteProof, hexToBytes32, TREE_LEVELS, VoteProof } from "../../scripts/generate-proof";
import { getPoseidonHasher } from "../../scripts/poseidon";
import { voteIdFromPoll } from "../../scripts/vote-id";
import { pollAddress } from "../../scripts/poll-address";
import { chainNow } from "../../scripts/poll-phase";
import { createVoterIdentity, generatePrivKey, buildPathLocally, VoterIdentity } from "../../scripts/voter";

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

/** Pelny depozyt: kazdy wyborca = cast_vote (rent nullifiera + oplata) + reveal_vote (oplata). */
export async function fullDeposit(connection: anchor.web3.Connection, voters = 64): Promise<number> {
  return voters * ((await refundPerVote(connection)) + TX_FEE);
}

export interface OpenPoll {
  program: Program<VotingZk>;
  organizer: anchor.web3.Keypair;
  pollId: bigint;
  pollPda: anchor.web3.PublicKey;
  votingEndsAt: number;
  revealEndsAt: number;
  manualClose: boolean;
  voters: VoterIdentity[];
  leaves: bigint[];
  root: bigint;
  rootBytes: number[];
}

export interface PollWithVote {
  organizer: anchor.web3.Keypair;
  pollPda: anchor.web3.PublicKey;
  rootBytes: number[];
  proof: VoteProof;
  nullifierPda: anchor.web3.PublicKey;
  vote: 0 | 1;
  salt: bigint;
}

/**
 * Organizator (nowy portfel — Poll PDA = [poll, authority]) rejestruje `nVoters`
 * wyborcow (tylko ich liscie) i otwiera glosowanie z depozytem `depositLamports`.
 */
export async function openPoll(
  program: Program<VotingZk>,
  depositLamports: number,
  nVoters = 8,
  /** Ci sami wyborcy co w innym glosowaniu => identyczny merkle_root. */
  reuseVoters?: VoterIdentity[],
  /**
   * Domyslnie: nowy organizator, poll_id = 1, manual_close = true (testy koncza fazy
   * od razu przez end_voting/end_reveal), terminy: 1h glosowania + 1h ujawniania.
   */
  opts: {
    organizer?: anchor.web3.Keypair;
    pollId?: bigint;
    manualClose?: boolean;
    votingSecs?: number;
    revealSecs?: number;
  } = {}
): Promise<OpenPoll> {
  const connection = program.provider.connection;
  const organizer = opts.organizer ?? (await fundedKeypair(connection));
  const pollId = opts.pollId ?? BigInt(1);
  const manualClose = opts.manualClose ?? true;
  const now = await chainNow(connection);
  const votingEndsAt = now + (opts.votingSecs ?? 3600);
  const revealEndsAt = votingEndsAt + (opts.revealSecs ?? 3600);
  const hash = await getPoseidonHasher();

  const voters = reuseVoters ?? Array.from({ length: nVoters }, () => createVoterIdentity(hash));
  const leaves = voters.map((v) => v.leaf);
  const root = MerkleTree.fromLeaves(TREE_LEVELS, hash, leaves).getRoot();
  const rootBytes = Array.from(hexToBytes32(root));

  const pollPda = pollAddress(program.programId, organizer.publicKey, pollId);

  await program.methods
    .initializePoll(
      new anchor.BN(pollId.toString()),
      rootBytes,
      new anchor.BN(depositLamports),
      new anchor.BN(votingEndsAt),
      new anchor.BN(revealEndsAt),
      manualClose,
    )
    .accounts({
      authority:     organizer.publicKey,
      poll:          pollPda,
      systemProgram: anchor.web3.SystemProgram.programId,
    } as any)
    .signers([organizer])
    .rpc();

  return {
    program, organizer, pollId, pollPda, voters, leaves, root, rootBytes,
    votingEndsAt, revealEndsAt, manualClose,
  };
}

/** Wyborca nr `voterIndex` liczy sciezke z publicznej listy lisci i generuje dowod. */
export async function proveVote(
  poll: OpenPoll,
  voterIndex: number,
  vote: 0 | 1,
  /** Tylko do testow: wymusza inny vote_id niz ten liczony z adresu Poll. */
  voteIdOverride?: bigint
): Promise<PollWithVote> {
  const hash = await getPoseidonHasher();
  const me = poll.voters[voterIndex];
  const { path: merklePath, indices } =
    buildPathLocally(me, poll.leaves, TREE_LEVELS, hash, poll.root);
  const voteId = voteIdOverride ?? voteIdFromPoll(poll.pollPda);
  const salt = generatePrivKey();

  const proof = await generateVoteProof({
    priv_key:       me.privKey.toString(),
    vote:           vote === 1 ? "1" : "0",
    salt:           salt.toString(),
    merkle_path:    merklePath.map((p) => p.toString()),
    merkle_indices: indices.map((i) => i.toString()),
    merkle_root:    poll.root.toString(),
    vote_id:        voteId.toString(),
  });

  const [nullifierPda] = anchor.web3.PublicKey.findProgramAddressSync(
    [Buffer.from("nullifier"), poll.pollPda.toBuffer(), Buffer.from(proof.nullifier)],
    poll.program.programId
  );

  return {
    organizer: poll.organizer,
    pollPda:   poll.pollPda,
    rootBytes: poll.rootBytes,
    proof,
    nullifierPda,
    vote,
    salt,
  };
}

/** Skrot: glosowanie z 8 wyborcami, dowod glosu "za" wyborcy nr 3 (mieszane bity sciezki). */
export async function openPollAndProve(
  program: Program<VotingZk>,
  depositLamports: number
): Promise<PollWithVote> {
  return proveVote(await openPoll(program, depositLamports), 3, 1);
}

type PollRef = { organizer: anchor.web3.Keypair; pollPda: anchor.web3.PublicKey };

/** Organizator recznie konczy glosowanie (wymaga manual_close). */
export async function endVoting(program: Program<VotingZk>, f: PollRef) {
  await program.methods
    .endVoting()
    .accounts({ authority: f.organizer.publicKey, poll: f.pollPda } as any)
    .signers([f.organizer])
    .rpc();
}

/** Organizator recznie konczy ujawnianie (wymaga manual_close). */
export async function endReveal(program: Program<VotingZk>, f: PollRef) {
  await program.methods
    .endReveal()
    .accounts({ authority: f.organizer.publicKey, poll: f.pollPda } as any)
    .signers([f.organizer])
    .rpc();
}

/** Finalizacja — `caller` dowolny (domyslnie portfel providera), pieniadze ida do organizatora. */
export async function finalizePoll(
  program: Program<VotingZk>,
  f: PollRef,
  caller?: anchor.web3.Keypair
) {
  return program.methods
    .finalizePoll()
    .accounts({
      caller:    caller?.publicKey ?? program.provider.publicKey!,
      poll:      f.pollPda,
      authority: f.organizer.publicKey,
    } as any)
    .signers(caller ? [caller] : [])
    .rpc();
}

/** Zamyka podane nullifiery sfinalizowanego glosowania (rent do organizatora). */
export async function closeNullifiers(
  program: Program<VotingZk>,
  f: PollRef,
  nullifiers: anchor.web3.PublicKey[]
) {
  return program.methods
    .closeNullifiers()
    .accounts({
      caller:    program.provider.publicKey!,
      poll:      f.pollPda,
      authority: f.organizer.publicKey,
    } as any)
    .remainingAccounts(nullifiers.map((pubkey) => ({ pubkey, isWritable: true, isSigner: false })))
    .rpc();
}

/**
 * Oczekuje bledu zawierajacego `code` (nazwa bledu Anchora albo fragment komunikatu).
 * Pokazuje pelny tekst bledu z logami, gdy kod sie nie zgadza.
 */
export async function expectError(p: Promise<unknown>, code: string | RegExp) {
  try {
    await p;
  } catch (err: any) {
    const text = String(err?.message ?? err) + JSON.stringify(err?.logs ?? err?.transactionLogs ?? []);
    const ok = typeof code === "string" ? text.includes(code) : code.test(text);
    if (!ok) throw new Error(`Oczekiwano ${code}, a jest:\n${text}`);
    return;
  }
  throw new Error(`Oczekiwano bledu ${code}, a operacja sie powiodla`);
}

/** snarkjs trzyma workery krzywej BN128 — bez tego mocha nie konczy procesu. */
export async function terminateSnarkjs() {
  const curve = (globalThis as any).curve_bn128;
  if (curve) await curve.terminate();
}
