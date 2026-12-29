/**
 * voting-zk.ts — Testy integracyjne dla programu voting-zk
 *
 * Pokrycie:
 *   - initialize_poll: tworzenie Poll account (z terminami i flaga manual_close)
 *   - cast_vote: odrzucanie zlego roota / falszywego dowodu, prawdziwy dowod z obcego portfela
 *   - end_voting: konczy przyjmowanie glosow, tylko organizator
 *   - wejscia publiczne >= r: ten sam dowod z nullifier + r / commitment + r jest odrzucany
 * Terminy, finalizacja i zwrot pieniedzy: tests/deadlines.test.ts
 */

import * as anchor from "@coral-xyz/anchor";
import { Program } from "@coral-xyz/anchor";
import { VotingZk } from "../target/types/voting_zk";
import { assert } from "chai";
import * as crypto from "crypto";
import { pollAddress } from "../scripts/poll-address";
import { chainNow, pollPhase, waitForChainTime } from "../scripts/poll-phase";
import { FIELD_R } from "../scripts/poseidon";
import { hexToBytes32 } from "../scripts/proof-format";
import {
  NULLIFIER_ACCOUNT_LEN, PollWithVote, TX_FEE, expectError, fundedKeypair, openPollAndProve,
  refundPerVote, terminateSnarkjs, txFee,
} from "./helpers/vote-fixture";

describe("voting-zk", () => {
  const provider = anchor.AnchorProvider.env();
  anchor.setProvider(provider);
  const program = anchor.workspace.VotingZk as Program<VotingZk>;
  const authority = provider.wallet;

  // Pomocnicze dane (losowy root — dowody i tak sa falszywe w tych testach)
  /** Losowy element pola: 31 losowych bajtow < 2^248 < r (pelne 32 bajty sa >= r w ok. 81% przypadkow). */
  const randomField = () => [0, ...crypto.randomBytes(31)];

  const merkleRoot = randomField();
  const differentRoot = randomField();

  const POLL_ID = new anchor.BN(1);
  let pollPda: anchor.web3.PublicKey;
  let votingEndsAt: number;
  let revealEndsAt: number;

  before(async () => {
    pollPda = pollAddress(program.programId, authority.publicKey, 1);
    const now = await chainNow(provider.connection);
    votingEndsAt = now + 3600;
    revealEndsAt = votingEndsAt + 3600;
  });

  const init = () =>
    program.methods
      .initializePoll(
        POLL_ID, merkleRoot, new anchor.BN(0),
        new anchor.BN(votingEndsAt), new anchor.BN(revealEndsAt), true,
      )
      .accounts({
        authority:     authority.publicKey,
        poll:          pollPda,
        systemProgram: anchor.web3.SystemProgram.programId,
      } as any)
      .rpc();

  /** cast_vote z falszywym (zerowym) dowodem — do testow odrzucania. */
  const castFake = (root: number[]) => {
    const nullifier = randomField();
    const [nullifierPda] = anchor.web3.PublicKey.findProgramAddressSync(
      [Buffer.from("nullifier"), pollPda.toBuffer(), Buffer.from(nullifier)],
      program.programId
    );
    return program.methods
      .castVote(Array.from(new Uint8Array(256)), nullifier, root, randomField())
      .accounts({
        payer:            authority.publicKey,
        poll:             pollPda,
        nullifierAccount: nullifierPda,
        systemProgram:    anchor.web3.SystemProgram.programId,
      } as any)
      .rpc();
  };

  // ----------------------------------------------------------------
  // Test 1: Inicjalizacja
  // ----------------------------------------------------------------
  describe("initialize_poll", () => {
    it("tworzy Poll account z poprawnymi wartosciami i terminami", async () => {
      await init();

      const poll = await program.account.poll.fetch(pollPda);
      assert.equal(pollPhase(poll, await chainNow(provider.connection)), "voting");
      assert.deepEqual(poll.merkleRoot, merkleRoot, "Merkle root niezgodny");
      assert.equal(poll.totalVotes.toNumber(), 0, "Licznik glosow powinien byc 0");
      assert.equal(poll.authority.toBase58(), authority.publicKey.toBase58(), "Authority niezgodny");
      assert.equal(poll.votingEndsAt.toNumber(), votingEndsAt);
      assert.equal(poll.revealEndsAt.toNumber(), revealEndsAt);
      assert.isTrue(poll.manualClose);
      assert.isFalse(poll.finalized);
    });

    it("nie mozna inicjalizowac dwa razy (PDA juz istnieje)", async () => {
      await expectError(init(), "already in use");
    });
  });

  // ----------------------------------------------------------------
  // Test 2: cast_vote — odrzucanie
  // ----------------------------------------------------------------
  describe("cast_vote", () => {
    it("odrzuca glos z blednym merkle_root", async () => {
      await expectError(castFake(differentRoot), "InvalidMerkleRoot");
    });

    it("odrzuca falszywy proof", async () => {
      await expectError(castFake(merkleRoot), "InvalidProof");
    });
  });

  // ----------------------------------------------------------------
  // Test 3: end_voting (reczne zakonczenie — manual_close)
  // ----------------------------------------------------------------
  describe("end_voting", () => {
    it("obcy portfel nie zakonczy glosowania", async () => {
      const fakeAuthority = await fundedKeypair(provider.connection);
      // Seedy PDA licza sie z klucza podpisujacego => obcy klucz to inny adres
      await expectError(
        program.methods
          .endVoting()
          .accounts({ authority: fakeAuthority.publicKey, poll: pollPda } as any)
          .signers([fakeAuthority])
          .rpc(),
        /ConstraintSeeds|seeds constraint/
      );
    });

    it("organizator konczy glosowanie — zaczyna sie ujawnianie", async () => {
      await program.methods
        .endVoting()
        .accounts({ authority: authority.publicKey, poll: pollPda } as any)
        .rpc();

      const poll = await program.account.poll.fetch(pollPda);
      // czas RPC bywa ~1 s za zegarem programu — czekamy, az dogoni nowy termin
      await waitForChainTime(provider.connection, poll.votingEndsAt.toNumber());
      assert.equal(pollPhase(poll, await chainNow(provider.connection)), "reveal");
      assert.isAtMost(poll.votingEndsAt.toNumber(), votingEndsAt, "Termin mozna tylko skrocic");
    });

    it("odrzuca glos po zakonczeniu glosowania (VotingEnded)", async () => {
      await expectError(castFake(merkleRoot), "VotingEnded");
    });
  });

  // ----------------------------------------------------------------
  // Test 5: Szczesliwa sciezka — prawdziwy dowod Groth16, wyslany z obcego portfela
  // ----------------------------------------------------------------
  describe("cast_vote: prawdziwy ZK proof, platnik niezwiazany z wyborca", () => {
    after(terminateSnarkjs);

    // Platnik jest JEDYNYM podpisujacym i placi oplate transakcji (feePayer).
    // .rpc() ustawiloby jako feePayer portfel providera — wtedy saldo platnika
    // nie odzwierciedlaloby rzeczywistego kosztu glosu.
    async function castFrom(payer: anchor.web3.Keypair, f: PollWithVote) {
      const tx = await program.methods
        .castVote(
          Array.from(f.proof.proofBytes),
          Array.from(f.proof.nullifier),
          f.rootBytes,
          Array.from(f.proof.voteCommitment),
        )
        .accounts({
          payer:            payer.publicKey,
          poll:             f.pollPda,
          nullifierAccount: f.nullifierPda,
          systemProgram:    anchor.web3.SystemProgram.programId,
        } as any)
        // Weryfikacja Groth16 (pairing alt_bn128) przekracza domyslne 200k CU
        .preInstructions([
          anchor.web3.ComputeBudgetProgram.setComputeUnitLimit({ units: 1_400_000 }),
        ])
        .transaction();
      tx.feePayer = payer.publicKey;
      return anchor.web3.sendAndConfirmTransaction(provider.connection, tx, [payer], {
        commitment: "confirmed",
      });
    }

    it("glos przechodzi, a depozyt Poll w calosci pokrywa koszty platnika", async () => {
      const conn = provider.connection;
      const refund = await refundPerVote(conn);
      const f = await openPollAndProve(program, 64 * refund);

      // Portfel, ktory nie ma nic wspolnego ani z lisciem w drzewie, ani z organizatorem
      const stranger = await fundedKeypair(conn);
      const payerBefore = await conn.getBalance(stranger.publicKey);
      const pollBefore  = await conn.getBalance(f.pollPda);

      const sig = await castFrom(stranger, f);
      const fee = await txFee(conn, sig);

      const poll = await program.account.poll.fetch(f.pollPda);
      assert.equal(poll.totalVotes.toNumber(), 1, "total_votes powinno byc 1");
      assert.deepEqual(poll.voteCommitments[0], Array.from(f.proof.voteCommitment));

      const nullifierAcc = await program.account.nullifierAccount.fetch(f.nullifierPda);
      assert.deepEqual(nullifierAcc.nullifier, Array.from(f.proof.nullifier));

      // Rent nullifiera wraca w calosci, oplata — stala TX_FEE_REFUND (5000).
      // Przy standardowej oplacie 5000 lamportow platnik wychodzi dokladnie na zero.
      // (Lokalny walidator potrafi pobrac inna oplate, dlatego bierzemy meta.fee.)
      assert.equal(await conn.getBalance(stranger.publicKey), payerBefore - fee + TX_FEE,
        "Platnik powinien odzyskac rent i oplate za podpis");
      assert.equal(await conn.getBalance(f.pollPda), pollBefore - refund,
        "Poll powinien oddac dokladnie rent nullifiera + oplate");
    });

    it("bez depozytu glos nadal przechodzi, tylko bez zwrotu", async () => {
      const conn = provider.connection;
      const f = await openPollAndProve(program, 0);
      const payer = await fundedKeypair(conn);
      const payerBefore = await conn.getBalance(payer.publicKey);
      const pollBefore  = await conn.getBalance(f.pollPda);

      const fee = await txFee(conn, await castFrom(payer, f));

      const poll = await program.account.poll.fetch(f.pollPda);
      assert.equal(poll.totalVotes.toNumber(), 1);
      const rent = await conn.getMinimumBalanceForRentExemption(NULLIFIER_ACCOUNT_LEN);
      assert.equal(await conn.getBalance(payer.publicKey), payerBefore - fee - rent,
        "Bez depozytu platnik ponosi oplate i rent nullifiera");
      assert.equal(await conn.getBalance(f.pollPda), pollBefore,
        "Poll nie moze zejsc ponizej rentu");
    });

    it("ten sam dowod drugi raz jest odrzucany (nullifier juz uzyty)", async () => {
      const conn = provider.connection;
      const f = await openPollAndProve(program, 64 * (await refundPerVote(conn)));
      await castFrom(await fundedKeypair(conn), f);

      try {
        await castFrom(await fundedKeypair(conn), f);
        assert.fail("Drugi glos z tym samym nullifierem nie powinien przejsc");
      } catch (err: any) {
        assert.include(String(err.message ?? err) + JSON.stringify(err.logs ?? []), "already in use");
      }
      const poll = await program.account.poll.fetch(f.pollPda);
      assert.equal(poll.totalVotes.toNumber(), 1);
    });

    // Atak: x i x + r to dla krzywej ta sama liczba (r * P = 0), wiec dowod przechodzi
    // weryfikacje, ale surowe bajty x + r to inny seed PDA nullifiera = drugi glos.
    /** Ten sam dowod, ale nullifier albo commitment powiekszony o r. */
    function plusR(f: PollWithVote, field: "nullifier" | "voteCommitment"): PollWithVote {
      const shifted = hexToBytes32(BigInt("0x" + Buffer.from(f.proof[field]).toString("hex")) + FIELD_R);
      const proof = { ...f.proof, [field]: shifted };
      const nullifierPda = anchor.web3.PublicKey.findProgramAddressSync(
        [Buffer.from("nullifier"), f.pollPda.toBuffer(), Buffer.from(proof.nullifier)],
        program.programId,
      )[0];
      return { ...f, proof, nullifierPda };
    }

    it("ATAK: ten sam dowod z nullifier + r jest odrzucany (PublicInputOutOfField)", async () => {
      const conn = provider.connection;
      const f = await openPollAndProve(program, 64 * (await refundPerVote(conn)));
      await castFrom(await fundedKeypair(conn), f);

      await expectError(castFrom(await fundedKeypair(conn), plusR(f, "nullifier")), "PublicInputOutOfField");
      const poll = await program.account.poll.fetch(f.pollPda);
      assert.equal(poll.totalVotes.toNumber(), 1, "drugi glos przez nullifier + r nie moze przejsc");
    });

    it("ATAK: dowod z vote_commitment + r jest odrzucany (PublicInputOutOfField)", async () => {
      const conn = provider.connection;
      const f = await openPollAndProve(program, 64 * (await refundPerVote(conn)));

      await expectError(castFrom(await fundedKeypair(conn), plusR(f, "voteCommitment")), "PublicInputOutOfField");
      const poll = await program.account.poll.fetch(f.pollPda);
      assert.equal(poll.totalVotes.toNumber(), 0);
    });
  });
});
