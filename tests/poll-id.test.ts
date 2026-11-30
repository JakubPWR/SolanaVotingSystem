/**
 * poll-id.test.ts — wiele glosowan jednego organizatora.
 *
 * Poll PDA = [b"poll", authority, poll_id (u64 LE)]. Ten sam, staly portfel
 * organizatora moze prowadzic dowolnie wiele glosowan, takze rownolegle.
 *
 * Uruchamiane w ramach `npm test` (anchor test — wymaga walidatora).
 */

import * as anchor from "@coral-xyz/anchor";
import { Program } from "@coral-xyz/anchor";
import { VotingZk } from "../target/types/voting_zk";
import { assert } from "chai";
import { pollAddress, pollIdSeed, U64_MAX } from "../scripts/poll-address";
import { voteIdFromPoll } from "../scripts/vote-id";
import { chainNow, pollPhase, waitForChainTime } from "../scripts/poll-phase";
import {
  OpenPoll, PollWithVote, endVoting, fundedKeypair, openPoll, proveVote, terminateSnarkjs,
} from "./helpers/vote-fixture";

describe("poll_id: wiele glosowan jednego organizatora", () => {
  const provider = anchor.AnchorProvider.env();
  anchor.setProvider(provider);
  const program = anchor.workspace.VotingZk as Program<VotingZk>;

  let organizer: anchor.web3.Keypair;
  let poll1: OpenPoll;
  let poll2: OpenPoll;

  async function castInto(target: OpenPoll, v: PollWithVote) {
    const [nullifierPda] = anchor.web3.PublicKey.findProgramAddressSync(
      [Buffer.from("nullifier"), target.pollPda.toBuffer(), Buffer.from(v.proof.nullifier)],
      program.programId
    );
    return program.methods
      .castVote(
        Array.from(v.proof.proofBytes),
        Array.from(v.proof.nullifier),
        target.rootBytes,
        Array.from(v.proof.voteCommitment),
      )
      .accounts({
        payer:            provider.wallet.publicKey,
        poll:             target.pollPda,
        nullifierAccount: nullifierPda,
        systemProgram:    anchor.web3.SystemProgram.programId,
      } as any)
      .preInstructions([
        anchor.web3.ComputeBudgetProgram.setComputeUnitLimit({ units: 1_400_000 }),
      ])
      .rpc();
  }

  before(async () => {
    organizer = await fundedKeypair(provider.connection, 5);
    poll1 = await openPoll(program, 0, 8, undefined, { organizer, pollId: BigInt(1) });
    // Ci sami wyborcy w drugim glosowaniu tego samego organizatora
    poll2 = await openPoll(program, 0, 8, poll1.voters, { organizer, pollId: BigInt(2) });
  });

  after(terminateSnarkjs);

  it("adres liczony w kliencie (pollAddress) to konto zalozone przez program", async () => {
    for (const p of [poll1, poll2]) {
      assert.equal(
        pollAddress(program.programId, organizer.publicKey, p.pollId).toBase58(),
        p.pollPda.toBase58()
      );
      const acc = await program.account.poll.fetch(p.pollPda);
      assert.equal(acc.authority.toBase58(), organizer.publicKey.toBase58());
      assert.equal(acc.pollId.toString(), p.pollId.toString());
    }
    assert.notEqual(poll1.pollPda.toBase58(), poll2.pollPda.toBase58());
  });

  it("ten sam poll_id drugi raz jest odrzucany (already in use)", async () => {
    try {
      await openPoll(program, 0, 8, undefined, { organizer, pollId: BigInt(1) });
      assert.fail("Drugie glosowanie z tym samym poll_id nie powinno powstac");
    } catch (err: any) {
      const text = String(err?.message ?? err) + JSON.stringify(err?.logs ?? []);
      assert.isTrue(text.includes("already in use"), `Nieoczekiwany blad:\n${text}`);
    }
  });

  it("glosowania sa niezalezne: glos i zakonczenie jednego nie dotyka drugiego", async () => {
    await castInto(poll1, await proveVote(poll1, 2, 1));
    await endVoting(program, poll1);

    const p1 = await program.account.poll.fetch(poll1.pollPda);
    const p2 = await program.account.poll.fetch(poll2.pollPda);
    // czas RPC bywa ~1 s za zegarem programu — czekamy, az dogoni nowy termin
    await waitForChainTime(provider.connection, p1.votingEndsAt.toNumber());
    const now = await chainNow(provider.connection);
    assert.equal(pollPhase(p1, now), "reveal");
    assert.equal(p1.totalVotes.toNumber(), 1);
    assert.equal(pollPhase(p2, now), "voting", "Zakonczenie glosowania 1 nie moze zakonczyc glosowania 2");
    assert.equal(p2.totalVotes.toNumber(), 0);

    // Ten sam wyborca glosuje w otwartym glosowaniu 2 (inny vote_id => inny nullifier)
    await castInto(poll2, await proveVote(poll2, 2, 0));
    assert.equal((await program.account.poll.fetch(poll2.pollPda)).totalVotes.toNumber(), 1);
    assert.notEqual(voteIdFromPoll(poll1.pollPda), voteIdFromPoll(poll2.pollPda));
  });

  it("obcy portfel nie zakonczy glosowania organizatora", async () => {
    const stranger = await fundedKeypair(provider.connection);
    try {
      await program.methods
        .endVoting()
        .accounts({ authority: stranger.publicKey, poll: poll2.pollPda } as any)
        .signers([stranger])
        .rpc();
      assert.fail("Obcy nie powinien zakonczyc glosowania");
    } catch (err: any) {
      const text = String(err?.message ?? err) + JSON.stringify(err?.logs ?? []);
      assert.isTrue(/ConstraintSeeds|seeds constraint|Unauthorized/.test(text), `Nieoczekiwany blad:\n${text}`);
    }
    const p2 = await program.account.poll.fetch(poll2.pollPda);
    assert.equal(pollPhase(p2, await chainNow(provider.connection)), "voting");
  });

  it("poll_id obejmuje caly zakres u64 (0 i 2^64-1)", async () => {
    for (const id of [BigInt(0), U64_MAX]) {
      const p = await openPoll(program, 0, 2, undefined, { organizer, pollId: id });
      assert.equal((await program.account.poll.fetch(p.pollPda)).pollId.toString(), id.toString());
    }
    assert.throws(() => pollIdSeed(U64_MAX + BigInt(1)), /poza zakresem u64/);
    assert.throws(() => pollIdSeed(-1), /poza zakresem u64/);
  });
});
