/**
 * deadlines.test.ts — terminy, fazy, reczne zamykanie, finalizacja i zwrot pieniedzy.
 *
 * Fazy wynikaja z czasu lancucha (Poll::phase):
 *   glosowanie < voting_ends_at <= ujawnianie < reveal_ends_at <= finalize_poll
 * Czesc testow naprawde czeka na uplyw terminow (krotkie okna), czesc konczy fazy
 * recznie (manual_close) — oba sposoby przechodza przez te sama kontrole w programie.
 *
 * Uruchamiane w ramach `npm test` (anchor test — wymaga walidatora).
 */

import * as anchor from "@coral-xyz/anchor";
import { Program } from "@coral-xyz/anchor";
import { VotingZk } from "../target/types/voting_zk";
import { assert } from "chai";
import { hexToBytes32 } from "../scripts/generate-proof";
import { chainNow, pollPhase, waitForChainTime } from "../scripts/poll-phase";
import {
  OpenPoll, PollWithVote, closeNullifiers, endReveal, endVoting, expectError, finalizePoll,
  fullDeposit, fundedKeypair, openPoll, proveVote, terminateSnarkjs,
} from "./helpers/vote-fixture";

/** = Poll::FINAL_LEN (Poll::LEN 2183 B bez 64 commitmentow po 32 B). */
const POLL_FINAL_LEN = 2183 - 32 * 64;

describe("terminy, fazy i finalizacja", () => {
  const provider = anchor.AnchorProvider.env();
  anchor.setProvider(provider);
  const program = anchor.workspace.VotingZk as Program<VotingZk>;
  const conn = provider.connection;

  let organizer: anchor.web3.Keypair;
  let nextId = BigInt(100);
  const open = (opts: Parameters<typeof openPoll>[4] = {}, nVoters = 4) =>
    openPoll(program, 0, nVoters, undefined, { organizer, pollId: nextId++, ...opts });

  async function castInto(p: OpenPoll, v: PollWithVote) {
    return program.methods
      .castVote(
        Array.from(v.proof.proofBytes),
        Array.from(v.proof.nullifier),
        p.rootBytes,
        Array.from(v.proof.voteCommitment),
      )
      .accounts({
        payer:            provider.wallet.publicKey,
        poll:             p.pollPda,
        nullifierAccount: v.nullifierPda,
        systemProgram:    anchor.web3.SystemProgram.programId,
      } as any)
      .preInstructions([
        anchor.web3.ComputeBudgetProgram.setComputeUnitLimit({ units: 1_400_000 }),
      ])
      .rpc();
  }

  const reveal = (p: OpenPoll, v: PollWithVote) =>
    program.methods
      .revealVote(v.vote, Array.from(hexToBytes32(v.salt)))
      .accounts({ payer: provider.wallet.publicKey, poll: p.pollPda } as any)
      .rpc();

  const phaseOf = async (p: OpenPoll) =>
    pollPhase(await program.account.poll.fetch(p.pollPda), await chainNow(conn));

  /**
   * Po recznym zakonczeniu fazy czas RPC moze byc ~1 s za zegarem programu.
   * Czekamy, az dogoni nowy termin, zanim sprawdzimy faze po stronie klienta.
   */
  async function settle(p: OpenPoll) {
    const acc = await program.account.poll.fetch(p.pollPda);
    const now = await chainNow(conn);
    const ends = [acc.votingEndsAt.toNumber(), acc.revealEndsAt.toNumber()].filter((t) => t >= now - 5);
    if (ends.length) await waitForChainTime(conn, Math.min(...ends));
  }

  before(async () => {
    organizer = await fundedKeypair(conn, 10);
  });

  after(terminateSnarkjs);

  // ----------------------------------------------------------------
  describe("initialize_poll: walidacja terminow", () => {
    it("koniec glosowania w przeszlosci jest odrzucany (InvalidDeadlines)", async () => {
      await expectError(open({ votingSecs: -10 }), "InvalidDeadlines");
    });

    it("koniec ujawniania nie pozniej niz koniec glosowania jest odrzucany (InvalidDeadlines)", async () => {
      await expectError(open({ revealSecs: 0 }), "InvalidDeadlines");
    });

    it("bez manual_close okno ujawniania < 1h jest odrzucane (RevealWindowTooShort)", async () => {
      await expectError(open({ manualClose: false, revealSecs: 3599 }), "RevealWindowTooShort");
      await open({ manualClose: false, revealSecs: 3600 }); // dokladnie minimum — OK
    });

    it("z manual_close krotkie okno ujawniania jest dozwolone", async () => {
      const p = await open({ manualClose: true, revealSecs: 5 });
      assert.equal(await phaseOf(p), "voting");
    });
  });

  // ----------------------------------------------------------------
  describe("bez manual_close: fazy zmieniaja sie tylko z uplywem czasu", () => {
    let p: OpenPoll;
    let early: PollWithVote;

    before(async () => {
      p = await open({ manualClose: false, votingSecs: 8 });
    });

    it("organizator NIE moze recznie zakonczyc glosowania (ManualCloseDisabled)", async () => {
      await expectError(endVoting(program, p), "ManualCloseDisabled");
    });

    it("w trakcie glosowania: glos przechodzi, ujawnienie jest odrzucane (VotingNotEnded)", async () => {
      early = await proveVote(p, 0, 1);
      await castInto(p, early);
      await expectError(reveal(p, early), "VotingNotEnded");
    });

    it("po voting_ends_at: glos odrzucony (VotingEnded), ujawnienie dziala", async () => {
      const late = await proveVote(p, 1, 0);
      await waitForChainTime(conn, p.votingEndsAt);
      assert.equal(await phaseOf(p), "reveal");

      await expectError(castInto(p, late), "VotingEnded");
      await reveal(p, early);
      assert.equal((await program.account.poll.fetch(p.pollPda)).votesYes.toNumber(), 1);
    });

    it("ujawniania tez nie da sie skrocic, a finalizacja czeka na termin", async () => {
      await expectError(endReveal(program, p), "ManualCloseDisabled");
      await expectError(finalizePoll(program, p), "RevealNotEnded");
    });
  });

  // ----------------------------------------------------------------
  describe("termin ujawniania wygasa sam (krotkie okna, bez recznego konczenia)", () => {
    it("glos nieujawniony w terminie nie liczy sie do wyniku", async () => {
      const p = await open({ manualClose: true, votingSecs: 8, revealSecs: 6 });
      const a = await proveVote(p, 0, 1);
      const b = await proveVote(p, 1, 0);
      await castInto(p, a);
      await castInto(p, b);

      await waitForChainTime(conn, p.votingEndsAt);
      await reveal(p, a);

      await waitForChainTime(conn, p.revealEndsAt);
      assert.equal(await phaseOf(p), "ended");
      await expectError(reveal(p, b), "RevealEnded");

      await finalizePoll(program, p);
      const acc = await program.account.poll.fetch(p.pollPda);
      assert.equal(acc.totalVotes.toNumber(), 2);
      assert.equal(acc.votesYes.toNumber(), 1);
      assert.equal(acc.votesNo.toNumber(), 0, "Glos B nie zostal ujawniony w terminie");
    });
  });

  // ----------------------------------------------------------------
  describe("manual_close: reczne konczenie faz tylko do przodu", () => {
    let p: OpenPoll;
    before(async () => {
      p = await open({ manualClose: true });
    });

    it("end_reveal w trakcie glosowania jest odrzucane (VotingNotEnded)", async () => {
      await expectError(endReveal(program, p), "VotingNotEnded");
    });

    it("end_voting -> ujawnianie; drugi end_voting odrzucony (VotingEnded)", async () => {
      await endVoting(program, p);
      await settle(p);
      assert.equal(await phaseOf(p), "reveal");
      await expectError(endVoting(program, p), "VotingEnded");
    });

    it("end_reveal -> zakonczone; dalej ani glosu, ani ujawnienia, ani drugiego end_reveal", async () => {
      const v = await proveVote(p, 0, 1);
      await endReveal(program, p);
      await waitForChainTime(conn, (await program.account.poll.fetch(p.pollPda)).revealEndsAt.toNumber());
      assert.equal(await phaseOf(p), "ended");

      await expectError(endReveal(program, p), "RevealEnded");
      await expectError(castInto(p, v), "VotingEnded");
      await expectError(reveal(p, v), "RevealEnded");
    });

    it("obcy portfel nie skroci fazy", async () => {
      const q = await open({ manualClose: true });
      const stranger = await fundedKeypair(conn);
      await expectError(
        endVoting(program, { organizer: stranger, pollPda: q.pollPda }),
        /ConstraintSeeds|seeds constraint/
      );
      assert.equal(await phaseOf(q), "voting");
    });
  });

  // ----------------------------------------------------------------
  describe("finalize_poll i close_nullifiers", () => {
    let p: OpenPoll;
    let votes: PollWithVote[];

    before(async () => {
      p = await openPoll(program, await fullDeposit(conn, 4), 4, undefined, {
        organizer, pollId: nextId++, manualClose: true,
      });
      votes = [await proveVote(p, 0, 1), await proveVote(p, 1, 0), await proveVote(p, 2, 1)];
      for (const v of votes) await castInto(p, v);
      await endVoting(program, p);
      await reveal(p, votes[0]); // za
      await reveal(p, votes[1]); // przeciw; votes[2] celowo nieujawniony
    });

    it("finalizacja przed koncem ujawniania jest odrzucana (RevealNotEnded)", async () => {
      await expectError(finalizePoll(program, p), "RevealNotEnded");
    });

    it("close_nullifiers przed finalizacja jest odrzucane (NotFinalized)", async () => {
      await expectError(closeNullifiers(program, p, [votes[0].nullifierPda]), "NotFinalized");
    });

    it("finalizuje OBCY portfel: konto maleje, wynik zostaje, pieniadze ida do organizatora", async () => {
      await endReveal(program, p);

      const stranger = await fundedKeypair(conn);
      const pollBefore = await conn.getBalance(p.pollPda);
      const orgBefore  = await conn.getBalance(organizer.publicKey);

      await finalizePoll(program, p, stranger);

      const keep = await conn.getMinimumBalanceForRentExemption(POLL_FINAL_LEN);
      const info = await conn.getAccountInfo(p.pollPda);
      assert.equal(info!.data.length, POLL_FINAL_LEN, "Konto Poll powinno zostac zmniejszone");
      assert.equal(info!.lamports, keep, "Na koncie zostaje tylko rent malego konta");
      assert.equal(
        await conn.getBalance(organizer.publicKey),
        orgBefore + (pollBefore - keep),
        "Organizator dostaje rent zwolnionego miejsca i reszte depozytu"
      );

      const acc = await program.account.poll.fetch(p.pollPda);
      assert.isTrue(acc.finalized);
      assert.equal(pollPhase(acc, await chainNow(conn)), "finalized");
      assert.equal(acc.totalVotes.toNumber(), 3);
      assert.equal(acc.votesYes.toNumber(), 1);
      assert.equal(acc.votesNo.toNumber(), 1);
      assert.lengthOf(acc.voteCommitments, 0);
      assert.equal(acc.authority.toBase58(), organizer.publicKey.toBase58());
    });

    it("po finalizacji: druga finalizacja, glos i ujawnienie sa odrzucane", async () => {
      await expectError(finalizePoll(program, p), "AlreadyFinalized");
      await expectError(reveal(p, votes[2]), "RevealEnded");
      const v = await proveVote(p, 3, 1);
      await expectError(castInto(p, v), "VotingEnded");
    });

    it("poll_id sfinalizowanego glosowania nie da sie uzyc ponownie (brak powtorki starych dowodow)", async () => {
      await expectError(
        openPoll(program, 0, 4, p.voters, { organizer, pollId: p.pollId }),
        "already in use"
      );
    });

    it("close_nullifiers odrzuca konta, ktore nie sa nullifierami tego glosowania", async () => {
      const other = await open({ manualClose: true });
      const foreign = await proveVote(other, 0, 1);
      await castInto(other, foreign);

      // nullifier innego glosowania
      await expectError(closeNullifiers(program, p, [foreign.nullifierPda]), "InvalidNullifierAccount");
      // konto programu, ale nie nullifier (samo konto Poll)
      await expectError(closeNullifiers(program, p, [p.pollPda]), "InvalidNullifierAccount");
      // zwykly portfel
      await expectError(closeNullifiers(program, p, [organizer.publicKey]), "InvalidNullifierAccount");
    });

    it("close_nullifiers zamyka nullifiery i oddaje ich rent organizatorowi", async () => {
      const pdas = votes.map((v) => v.nullifierPda);
      const rents = await Promise.all(pdas.map((k) => conn.getBalance(k)));
      const orgBefore = await conn.getBalance(organizer.publicKey);

      await closeNullifiers(program, p, pdas);

      for (const k of pdas) assert.isNull(await conn.getAccountInfo(k), "Nullifier powinien zniknac");
      assert.equal(
        await conn.getBalance(organizer.publicKey),
        orgBefore + rents.reduce((a, b) => a + b, 0)
      );
    });
  });
});
