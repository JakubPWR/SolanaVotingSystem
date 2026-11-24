/**
 * relayer.test.ts — glos wyslany przez relayera (relayer/server.ts).
 *
 * Sprawdza, ze:
 *   - jedynym podpisujacym transakcje cast_vote jest relayer (portfela wyborcy nie ma na lancuchu),
 *   - relayer wychodzi na zero dzieki zwrotowi z depozytu Poll,
 *   - falszywy dowod i powtorzony glos sa odrzucane w symulacji, wiec relayer za nie nie placi.
 *
 * Uruchamiane w ramach `npm test` (anchor test — wymaga walidatora).
 */

import * as anchor from "@coral-xyz/anchor";
import { Program } from "@coral-xyz/anchor";
import { VotingZk } from "../target/types/voting_zk";
import { assert } from "chai";
import { startRelayer, RunningRelayer } from "../relayer/server";
import { relayVote } from "../scripts/relayer-client";
import {
  TX_FEE, fundedKeypair, openPollAndProve, refundPerVote, terminateSnarkjs,
} from "./helpers/vote-fixture";

describe("relayer", () => {
  const provider = anchor.AnchorProvider.env();
  anchor.setProvider(provider);
  const program = anchor.workspace.VotingZk as Program<VotingZk>;
  const conn = provider.connection;

  let relayerKp: anchor.web3.Keypair;
  let relayer: RunningRelayer;

  before(async () => {
    relayerKp = await fundedKeypair(conn);
    relayer = await startRelayer({
      connection: conn,
      keypair: relayerKp,
      programId: program.programId,
    });
  });

  after(async () => {
    await relayer?.close();
    await terminateSnarkjs();
  });

  it("GET /health zwraca adres relayera", async () => {
    const res = await fetch(`${relayer.url}/health`);
    assert.equal(res.status, 200);
    assert.equal((await res.json() as any).relayer, relayerKp.publicKey.toBase58());
  });

  it("glos przez relayera: zapisany, podpisany tylko przez relayera, relayer wychodzi na zero", async () => {
    const f = await openPollAndProve(program, 64 * (await refundPerVote(conn)));
    const relayerBefore = await conn.getBalance(relayerKp.publicKey);

    const signature = await relayVote(relayer.url, f.pollPda, f.proof);

    const poll = await program.account.poll.fetch(f.pollPda);
    assert.equal(poll.totalVotes.toNumber(), 1);
    assert.isNotNull(await conn.getAccountInfo(f.nullifierPda), "Konto nullifiera powinno istniec");

    // Na lancuchu: jeden podpis, a platnikiem (pierwszym kontem) jest relayer
    const tx = await conn.getTransaction(signature, {
      commitment: "confirmed",
      maxSupportedTransactionVersion: 0,
    });
    assert.isNotNull(tx);
    const msg = tx!.transaction.message;
    assert.equal(tx!.transaction.signatures.length, 1, "Transakcja powinna miec jeden podpis");
    assert.equal(msg.header.numRequiredSignatures, 1);
    assert.equal(msg.staticAccountKeys[0].toBase58(), relayerKp.publicKey.toBase58());

    // Rent wraca w calosci, oplata — stala TX_FEE_REFUND; przy oplacie 5000 => dokladnie zero
    assert.equal(await conn.getBalance(relayerKp.publicKey), relayerBefore - tx!.meta!.fee + TX_FEE,
      "Zwrot z depozytu Poll powinien pokryc koszt relayera");
  });

  it("falszywy dowod jest odrzucany w symulacji — relayer nic nie placi", async () => {
    const f = await openPollAndProve(program, 64 * (await refundPerVote(conn)));
    const tampered = new Uint8Array(f.proof.proofBytes);
    tampered[200] ^= 0x01; // zepsuty proof_c
    const relayerBefore = await conn.getBalance(relayerKp.publicKey);

    try {
      await relayVote(relayer.url, f.pollPda, { ...f.proof, proofBytes: tampered });
      assert.fail("Relayer nie powinien przyjac falszywego dowodu");
    } catch (err: any) {
      assert.include(err.message, "Relayer odrzucil glos (400)");
      assert.match(err.message, /InvalidProof|CryptoError/);
    }

    assert.equal((await program.account.poll.fetch(f.pollPda)).totalVotes.toNumber(), 0);
    assert.equal(await conn.getBalance(relayerKp.publicKey), relayerBefore);
  });

  it("ten sam glos wyslany drugi raz jest odrzucany — relayer nic nie placi", async () => {
    const f = await openPollAndProve(program, 64 * (await refundPerVote(conn)));
    await relayVote(relayer.url, f.pollPda, f.proof);
    const relayerBefore = await conn.getBalance(relayerKp.publicKey);

    try {
      await relayVote(relayer.url, f.pollPda, f.proof);
      assert.fail("Drugi glos z tym samym nullifierem nie powinien przejsc");
    } catch (err: any) {
      assert.include(err.message, "already in use");
    }

    assert.equal((await program.account.poll.fetch(f.pollPda)).totalVotes.toNumber(), 1);
    assert.equal(await conn.getBalance(relayerKp.publicKey), relayerBefore);
  });

  it("odrzuca zle sformatowane zapytanie (400)", async () => {
    const res = await fetch(`${relayer.url}/relay`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ poll: "nie-adres", proofBytes: "00" }),
    });
    assert.equal(res.status, 400);
    assert.include((await res.json() as any).error, "poll");
  });
});
