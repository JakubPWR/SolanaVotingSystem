/**
 * vote-id.test.ts — dowod i nullifier sa przypisane do jednego glosowania.
 *
 * Dwa glosowania A i B z TYMI SAMYMI wyborcami (ten sam merkle_root) — najgorszy
 * przypadek: rozni je tylko adres Poll, czyli tylko vote_id.
 *   - dowod z A wyslany do B musi byc odrzucony (brak "przenoszenia glosow"),
 *   - ten sam wyborca ma w A i B rozne nullifiery (brak laczenia miedzy glosowaniami),
 *   - dowod z dawnym, 7-bajtowym vote_id jest odrzucany.
 *
 * Uruchamiane w ramach `npm test` (anchor test — wymaga walidatora).
 */

import * as anchor from "@coral-xyz/anchor";
import { Program } from "@coral-xyz/anchor";
import { VotingZk } from "../target/types/voting_zk";
import { assert } from "chai";
import { VOTE_ID_BYTES, voteIdFromPoll } from "../scripts/vote-id";
import { FIELD_R } from "../scripts/poseidon";
import {
  OpenPoll, PollWithVote, openPoll, proveVote, terminateSnarkjs,
} from "./helpers/vote-fixture";

describe("vote_id: dowod przypisany do glosowania", () => {
  const provider = anchor.AnchorProvider.env();
  anchor.setProvider(provider);
  const program = anchor.workspace.VotingZk as Program<VotingZk>;

  let pollA: OpenPoll;
  let pollB: OpenPoll;
  const VOTER = 2;

  /** cast_vote do `target` z dowodem `v` (ktory mogl powstac dla innego glosowania). */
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

  async function expectInvalidProof(p: Promise<unknown>) {
    try {
      await p;
    } catch (err: any) {
      const text = String(err?.message ?? err) + JSON.stringify(err?.logs ?? []);
      assert.isTrue(text.includes("InvalidProof"), `Oczekiwano InvalidProof, a jest:\n${text}`);
      return;
    }
    assert.fail("Dowod nie powinien przejsc");
  }

  before(async () => {
    pollA = await openPoll(program, 0, 8);
    pollB = await openPoll(program, 0, 8, pollA.voters);
  });

  after(terminateSnarkjs);

  it("A i B maja ten sam merkle_root, ale rozne vote_id", () => {
    assert.deepEqual(pollA.rootBytes, pollB.rootBytes);
    assert.notEqual(voteIdFromPoll(pollA.pollPda), voteIdFromPoll(pollB.pollPda));
  });

  it("vote_id to 31 bajtow adresu i zawsze miesci sie w polu BN254", () => {
    const id = voteIdFromPoll(pollA.pollPda);
    assert.equal(id, BigInt("0x" + pollA.pollPda.toBuffer().toString("hex").slice(0, 2 * VOTE_ID_BYTES)));
    assert.isTrue(id < BigInt(2) ** BigInt(8 * VOTE_ID_BYTES));
    assert.isTrue(BigInt(2) ** BigInt(8 * VOTE_ID_BYTES) < FIELD_R, "31 bajtow musi byc < r");
  });

  it("dowod wygenerowany dla A jest odrzucany w B (InvalidProof)", async () => {
    const forA = await proveVote(pollA, VOTER, 1);
    await expectInvalidProof(castInto(pollB, forA));

    const b = await program.account.poll.fetch(pollB.pollPda);
    assert.equal(b.totalVotes.toNumber(), 0, "Glos z A nie moze pojawic sie w B");
  });

  it("ten sam wyborca ma w A i B rozne nullifiery i moze glosowac w obu", async () => {
    const inA = await proveVote(pollA, VOTER, 1);
    const inB = await proveVote(pollB, VOTER, 0);
    assert.notDeepEqual(
      Array.from(inA.proof.nullifier),
      Array.from(inB.proof.nullifier),
      "Wspolny nullifier pozwolilby powiazac glosy jednej osoby"
    );

    await castInto(pollA, inA);
    await castInto(pollB, inB);
    assert.equal((await program.account.poll.fetch(pollA.pollPda)).totalVotes.toNumber(), 1);
    assert.equal((await program.account.poll.fetch(pollB.pollPda)).totalVotes.toNumber(), 1);
  });

  it("dowod z dawnym 7-bajtowym vote_id jest odrzucany", async () => {
    const oldVoteId = BigInt("0x" + pollA.pollPda.toBuffer().toString("hex").slice(0, 14));
    const stale = await proveVote(pollA, 4, 1, oldVoteId);
    await expectInvalidProof(castInto(pollA, stale));
  });
});
