/**
 * reveal.test.ts — faza ujawnienia glosow (reveal_vote) + paragon z saltem.
 *
 * Scenariusz na jednym glosowaniu (8 zarejestrowanych wyborcow):
 *   - wyborca A glosuje "za", wyborca B "przeciw" — przez relayera, z paragonem zapisanym PRZED wysylka,
 *   - po zakonczeniu glosowania: A ujawnia przez relayera (z paragonu z dysku), B bezposrednio z obcego portfela,
 *   - proby oszustwa (drugie ujawnienie, zly salt, glos 2, salt >= modul) sa odrzucane.
 *
 * Uruchamiane w ramach `npm test` (anchor test — wymaga walidatora).
 */

import * as anchor from "@coral-xyz/anchor";
import { Program } from "@coral-xyz/anchor";
import { VotingZk } from "../target/types/voting_zk";
import { assert } from "chai";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { startRelayer, RunningRelayer } from "../relayer/server";
import { relayReveal, relayVote } from "../scripts/relayer-client";
import { getPoseidonHasher, FIELD_R } from "../scripts/poseidon";
import { hexToBytes32 } from "../scripts/generate-proof";
import {
  createReceipt, loadReceipt, saveReceipt, updateReceipt, VoteReceipt,
} from "../scripts/vote-receipt";
import {
  OpenPoll, PollWithVote, TX_FEE, endVoting, fullDeposit, fundedKeypair, openPoll,
  proveVote, terminateSnarkjs, txFee,
} from "./helpers/vote-fixture";

describe("reveal_vote", () => {
  const provider = anchor.AnchorProvider.env();
  anchor.setProvider(provider);
  const program = anchor.workspace.VotingZk as Program<VotingZk>;
  const conn = provider.connection;

  let relayerKp: anchor.web3.Keypair;
  let relayer: RunningRelayer;
  let poll: OpenPoll;
  let voteA: PollWithVote; // "za"
  let voteB: PollWithVote; // "przeciw"
  let receiptDir: string;

  /** reveal_vote wyslane bezposrednio: `payer` jest jedynym podpisujacym i placi oplate. */
  async function revealFrom(payer: anchor.web3.Keypair, vote: number, salt: number[]) {
    const tx = await program.methods
      .revealVote(vote, salt)
      .accounts({ payer: payer.publicKey, poll: poll.pollPda } as any)
      .transaction();
    tx.feePayer = payer.publicKey;
    return anchor.web3.sendAndConfirmTransaction(conn, tx, [payer], { commitment: "confirmed" });
  }

  async function expectError(p: Promise<unknown>, code: string) {
    try {
      await p;
    } catch (err: any) {
      const text = String(err?.message ?? err) + JSON.stringify(err?.logs ?? err?.transactionLogs ?? []);
      assert.isTrue(text.includes(code), `Oczekiwano ${code}, a jest:\n${text}`);
      return;
    }
    assert.fail(`Oczekiwano bledu ${code}`);
  }

  const saltBytes = (salt: bigint) => Array.from(hexToBytes32(salt));

  before(async () => {
    receiptDir = fs.mkdtempSync(path.join(os.tmpdir(), "vote-receipts-"));
    relayerKp = await fundedKeypair(conn);
    relayer = await startRelayer({ connection: conn, keypair: relayerKp, programId: program.programId });

    poll = await openPoll(program, await fullDeposit(conn), 8);
    voteA = await proveVote(poll, 1, 1);
    voteB = await proveVote(poll, 5, 0);

    // Wyborca A: paragon zapisany PRZED wyslaniem glosu, potem glos przez relayera
    saveReceipt(createReceipt(poll.pollPda.toBase58(), 1, voteA.salt, voteA.proof, poll.revealEndsAt), receiptDir);
    const sigA = await relayVote(relayer.url, poll.pollPda, voteA.proof);
    updateReceipt(poll.pollPda.toBase58(), { castSignature: sigA }, receiptDir);

    await relayVote(relayer.url, poll.pollPda, voteB.proof);
  });

  after(async () => {
    await relayer?.close();
    fs.rmSync(receiptDir, { recursive: true, force: true });
    await terminateSnarkjs();
  });

  it("Poseidon: commitment z obwodu == Poseidon(vote, salt) liczony poza obwodem", async () => {
    const hash = await getPoseidonHasher();
    for (const v of [voteA, voteB]) {
      const expected = hash([BigInt(v.vote), v.salt]);
      assert.equal(BigInt("0x" + Buffer.from(v.proof.voteCommitment).toString("hex")), expected);
    }
  });

  it("paragon: plik 0600 z saltem i sygnatura, bez nadpisywania innym glosem", async () => {
    const file = path.join(receiptDir, `${poll.pollPda.toBase58()}.json`);
    assert.equal(fs.statSync(file).mode & 0o777, 0o600, "Paragon musi byc czytelny tylko dla wlasciciela");

    const r = loadReceipt(poll.pollPda.toBase58(), receiptDir)!;
    assert.equal(r.vote, 1);
    assert.equal(r.salt, Buffer.from(hexToBytes32(voteA.salt)).toString("hex"));
    assert.equal(r.voteCommitment, Buffer.from(voteA.proof.voteCommitment).toString("hex"));
    assert.isString(r.castSignature);
    assert.notProperty(r, "priv_key");

    // Drugi glos w tym samym glosowaniu nie moze nadpisac saltu pierwszego
    assert.throws(
      () => saveReceipt(createReceipt(poll.pollPda.toBase58(), 0, voteB.salt, voteB.proof), receiptDir),
      /innego glosu/
    );
  });

  it("ujawnienie w trakcie glosowania jest odrzucane (VotingNotEnded)", async () => {
    await expectError(
      revealFrom(await fundedKeypair(conn), 1, saltBytes(voteA.salt)),
      "VotingNotEnded"
    );
    // Relayer sprawdza to jeszcze przed symulacja
    const receipt = loadReceipt(poll.pollPda.toBase58(), receiptDir)!;
    await expectError(relayReveal(relayer.url, receipt), "Glosowanie jeszcze trwa");
  });

  it("po zakonczeniu glosowania: ujawnienie przez relayera z paragonu liczy glos, relayer wychodzi na zero", async () => {
    await endVoting(program, poll);

    const receipt: VoteReceipt = loadReceipt(poll.pollPda.toBase58(), receiptDir)!;
    const before = await conn.getBalance(relayerKp.publicKey);

    const sig = await relayReveal(relayer.url, receipt);
    updateReceipt(poll.pollPda.toBase58(), { revealSignature: sig }, receiptDir);

    const p = await program.account.poll.fetch(poll.pollPda);
    assert.equal(p.votesYes.toNumber(), 1);
    assert.equal(p.votesNo.toNumber(), 0);
    assert.equal(p.revealed.toNumber(), 0b01, "Glos A byl pierwszy w vote_commitments");

    // Na lancuchu tylko relayer; zwrot pokrywa oplate (przy oplacie 5000 => dokladnie zero)
    const tx = await conn.getTransaction(sig, { commitment: "confirmed", maxSupportedTransactionVersion: 0 });
    assert.equal(tx!.transaction.signatures.length, 1);
    assert.equal(tx!.transaction.message.staticAccountKeys[0].toBase58(), relayerKp.publicKey.toBase58());
    assert.equal(await conn.getBalance(relayerKp.publicKey), before - tx!.meta!.fee + TX_FEE);

    assert.isString(loadReceipt(poll.pollPda.toBase58(), receiptDir)!.revealSignature);
  });

  it("ujawnic moze kazdy, kto zna salt — tu obcy portfel bezposrednio", async () => {
    const stranger = await fundedKeypair(conn);
    const before = await conn.getBalance(stranger.publicKey);

    const sig = await revealFrom(stranger, 0, saltBytes(voteB.salt));
    const fee = await txFee(conn, sig);

    const p = await program.account.poll.fetch(poll.pollPda);
    assert.equal(p.votesYes.toNumber(), 1);
    assert.equal(p.votesNo.toNumber(), 1);
    assert.equal(p.revealed.toNumber(), 0b11);
    assert.equal(await conn.getBalance(stranger.publicKey), before - fee + TX_FEE);
  });

  it("drugie ujawnienie tego samego glosu jest odrzucane — relayer nic nie placi", async () => {
    const receipt = loadReceipt(poll.pollPda.toBase58(), receiptDir)!;
    const before = await conn.getBalance(relayerKp.publicKey);

    await expectError(relayReveal(relayer.url, receipt), "CommitmentNotFound");
    assert.equal(await conn.getBalance(relayerKp.publicKey), before);

    await expectError(revealFrom(await fundedKeypair(conn), 0, saltBytes(voteB.salt)), "CommitmentNotFound");
  });

  it("zly salt albo zly glos nie pasuje do zadnego commitmentu (CommitmentNotFound)", async () => {
    const payer = await fundedKeypair(conn);
    await expectError(revealFrom(payer, 1, saltBytes(voteA.salt + BigInt(1))), "CommitmentNotFound");
    // Prawdziwy salt A, ale odwrocony glos — nie da sie "przeglosowac" przy ujawnieniu
    await expectError(revealFrom(payer, 0, saltBytes(voteA.salt)), "CommitmentNotFound");
  });

  it("glos spoza {0,1} jest odrzucany (InvalidVote)", async () => {
    await expectError(revealFrom(await fundedKeypair(conn), 2, saltBytes(voteA.salt)), "InvalidVote");
  });

  it("salt >= modul pola BN254 jest odrzucany (InvalidSalt)", async () => {
    const payer = await fundedKeypair(conn);
    await expectError(revealFrom(payer, 1, Array(32).fill(0xff)), "InvalidSalt");
    // Granica: salt == r jest juz poza polem, salt == r - 1 jest poprawny (ale nie pasuje)
    await expectError(revealFrom(payer, 1, saltBytes(FIELD_R)), "InvalidSalt");
    await expectError(revealFrom(payer, 1, saltBytes(FIELD_R - BigInt(1))), "CommitmentNotFound");
  });

  it("wynik koncowy: 2 glosy, 1 za, 1 przeciw", async () => {
    const p = await program.account.poll.fetch(poll.pollPda);
    assert.equal(p.totalVotes.toNumber(), 2);
    assert.equal(p.votesYes.toNumber() + p.votesNo.toNumber(), p.totalVotes.toNumber());
  });
});
