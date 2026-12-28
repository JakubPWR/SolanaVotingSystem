/**
 * limits.test.ts — wartosci brzegowe i podstawione konta.
 *
 *   - limit Poll::MAX_VOTES = 64: glos nr 64 przechodzi, nr 65 => PollFull
 *   - ostatni bit maski `revealed` (indeks 63)
 *   - end_reveal z obcego portfela
 *   - finalize_poll / close_nullifiers z podstawionym adresem wyplaty
 */

import * as anchor from "@coral-xyz/anchor";
import { Program } from "@coral-xyz/anchor";
import { VotingZk } from "../target/types/voting_zk";
import { assert } from "chai";
import * as crypto from "crypto";
import { hexToBytes32 } from "../scripts/generate-proof";
import { MAX_VOTES, almostFullPoll } from "./helpers/full-poll";
import {
  OpenPoll, PollWithVote, endReveal, endVoting, expectError, finalizePoll, fundedKeypair,
  openPoll, proveVote, terminateSnarkjs,
} from "./helpers/vote-fixture";

describe("limity i podstawione konta", () => {
  const provider = anchor.AnchorProvider.env();
  anchor.setProvider(provider);
  const program = anchor.workspace.VotingZk as Program<VotingZk>;
  const conn = provider.connection;

  after(terminateSnarkjs);

  const cast = (p: { pollPda: anchor.web3.PublicKey; rootBytes: number[] }, v: {
    proofBytes: Uint8Array | number[]; nullifier: Uint8Array | number[]; voteCommitment: Uint8Array | number[];
  }) =>
    program.methods
      .castVote(Array.from(v.proofBytes), Array.from(v.nullifier), p.rootBytes, Array.from(v.voteCommitment))
      .accounts({
        payer: provider.wallet.publicKey,
        poll: p.pollPda,
        nullifierAccount: anchor.web3.PublicKey.findProgramAddressSync(
          [Buffer.from("nullifier"), p.pollPda.toBuffer(), Buffer.from(v.nullifier)], program.programId)[0],
        systemProgram: anchor.web3.SystemProgram.programId,
      } as any)
      .preInstructions([anchor.web3.ComputeBudgetProgram.setComputeUnitLimit({ units: 1_400_000 })])
      .rpc();

  // ----------------------------------------------------------------
  describe("limit 64 glosow (konto startowe z 63 glosami)", () => {
    let p: OpenPoll;
    let last: PollWithVote;

    before(async () => {
      p = { program, ...(await almostFullPoll()) };
      await conn.confirmTransaction(await conn.requestAirdrop(p.organizer.publicKey, 1e9), "confirmed");
      assert.equal((await program.account.poll.fetch(p.pollPda)).totalVotes.toNumber(), MAX_VOTES - 1);
    });

    it("glos nr 64 (ostatnie wolne miejsce) przechodzi", async () => {
      last = await proveVote(p, MAX_VOTES - 1, 1); // ostatni lisc drzewa: same prawe galezie
      await cast(p, last.proof);
      const acc = await program.account.poll.fetch(p.pollPda);
      assert.equal(acc.totalVotes.toNumber(), MAX_VOTES);
      assert.deepEqual(acc.voteCommitments[MAX_VOTES - 1], Array.from(last.proof.voteCommitment));
    });

    it("glos nr 65 jest odrzucany (PollFull)", async () => {
      const random = () => [0, ...crypto.randomBytes(31)];
      await expectError(
        cast(p, { proofBytes: Array(256).fill(0), nullifier: random(), voteCommitment: random() }),
        "PollFull",
      );
      assert.equal((await program.account.poll.fetch(p.pollPda)).totalVotes.toNumber(), MAX_VOTES);
    });

    it("ujawnienie glosu nr 64 ustawia ostatni bit maski (2^63)", async () => {
      await endVoting(program, p);
      await program.methods
        .revealVote(1, Array.from(hexToBytes32(last.salt)))
        .accounts({ payer: provider.wallet.publicKey, poll: p.pollPda } as any)
        .rpc();
      const acc = await program.account.poll.fetch(p.pollPda);
      assert.equal(acc.revealed.toString(), (BigInt(1) << BigInt(63)).toString());
      assert.equal(acc.votesYes.toNumber(), 1);
    });
  });

  // ----------------------------------------------------------------
  describe("podstawione konta", () => {
    let p: OpenPoll;
    let v: PollWithVote;
    let thief: anchor.web3.Keypair;

    const withAuthority = (method: "finalizePoll" | "closeNullifiers", authority: anchor.web3.PublicKey) =>
      (program.methods as any)[method]()
        .accounts({ caller: thief.publicKey, poll: p.pollPda, authority })
        .remainingAccounts(method === "closeNullifiers"
          ? [{ pubkey: v.nullifierPda, isWritable: true, isSigner: false }] : [])
        .signers([thief])
        .rpc();

    before(async () => {
      thief = await fundedKeypair(conn);
      p = await openPoll(program, 0, 2);
      v = await proveVote(p, 0, 1);
      await cast(p, v.proof);
      await endVoting(program, p);
    });

    it("obcy portfel nie zakonczy ujawniania (end_reveal)", async () => {
      await expectError(
        endReveal(program, { organizer: thief, pollPda: p.pollPda }),
        /ConstraintSeeds|ConstraintHasOne/,
      );
    });

    it("finalize_poll: wyplata na adres zlodzieja jest odrzucana", async () => {
      await endReveal(program, p);
      const before = await conn.getBalance(p.pollPda);
      await expectError(withAuthority("finalizePoll", thief.publicKey), /ConstraintAddress|ConstraintHasOne/);
      assert.equal(await conn.getBalance(p.pollPda), before, "saldo Poll bez zmian");
      assert.isFalse((await program.account.poll.fetch(p.pollPda)).finalized);
    });

    it("close_nullifiers: wyplata na adres zlodzieja jest odrzucana", async () => {
      await finalizePoll(program, p);
      await expectError(withAuthority("closeNullifiers", thief.publicKey), /ConstraintAddress|ConstraintHasOne/);
      assert.isNotNull(await conn.getAccountInfo(v.nullifierPda), "nullifier nadal istnieje");
    });
  });
});
