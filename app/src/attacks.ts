/**
 * app/src/attacks.ts — pokaz zabezpieczen: proby oszustwa i ich odrzucenie.
 *
 * Kazdy scenariusz to realna proba ataku przeciwko programowi na lancuchu (albo
 * relayerowi). Skrypt wypisuje, czy atak zostal odrzucony i z jakim bledem.
 * Konczy sie kodem 1, jesli ktorykolwiek atak przeszedl.
 *
 * Uruchomienie (lokalny walidator z wgranym programem, po `anchor build`):
 *   npm run demo:attacks
 */

import * as anchor from "@coral-xyz/anchor";
import { ComputeBudgetProgram, Connection, Keypair, PublicKey } from "@solana/web3.js";
import { MerkleTree, generateVoteProof, hexToBytes32, TREE_LEVELS, VoteProof } from "../../scripts/generate-proof";
import { FIELD_R, getPoseidonHasher } from "../../scripts/poseidon";
import { createVoterIdentity, generatePrivKey, VoterIdentity } from "../../scripts/voter";
import { relayReveal, relayVote } from "../../scripts/relayer-client";
import { createReceipt } from "../../scripts/vote-receipt";
import { pollAddress } from "../../scripts/poll-address";
import { chainNow, waitForChainTime } from "../../scripts/poll-phase";
import { voteIdFromPoll } from "../../scripts/vote-id";
import {
  CLUSTER, closeAllNullifiers, depositFor, errorReason, fundedKeypair, hex, nullifierAddress,
  prepareVote, programFor, terminateSnarkjs, useRelayer,
} from "../../scripts/client";

type Program = ReturnType<typeof programFor>;

interface Poll {
  pda: PublicKey;
  root: bigint;
  leaves: bigint[];
  identities: VoterIdentity[];
}

let attempted = 0;
let blocked = 0;

/** Wykonuje probe ataku; atak jest "zablokowany", gdy rzuci blad pasujacy do `expected`. */
async function attack(title: string, expected: RegExp, run: () => Promise<unknown>) {
  attempted++;
  process.stdout.write(`\n[${attempted}] ${title}\n`);
  try {
    await run();
    console.log("    ✗ ATAK PRZESZEDL — to blad bezpieczenstwa!");
  } catch (err: any) {
    const reason = errorReason(err);
    if (expected.test(reason) || expected.test(String(err?.message ?? err))) {
      blocked++;
      console.log(`    ✓ odrzucone: ${reason}`);
    } else {
      console.log(`    ? odrzucone, ale z nieoczekiwanym bledem: ${reason}`);
    }
  }
}

async function main() {
  console.log("==========================================");
  console.log(" Solana ZK Voting — pokaz zabezpieczen");
  console.log("==========================================");

  const connection = new Connection(CLUSTER, "confirmed");
  const organizer = await fundedKeypair(connection, 5);
  const program = programFor(connection, organizer);
  const relayer = await useRelayer(connection, program.programId, Keypair.generate());
  const hash = await getPoseidonHasher();
  let nextId = BigInt(Date.now());

  async function openPoll(opts: { manual: boolean; identities?: VoterIdentity[] }): Promise<Poll> {
    const identities = opts.identities ?? Array.from({ length: 4 }, () => createVoterIdentity(hash));
    const leaves = identities.map((i) => i.leaf);
    const root = MerkleTree.fromLeaves(TREE_LEVELS, hash, leaves).getRoot();
    const pollId = nextId++;
    const pda = pollAddress(program.programId, organizer.publicKey, pollId);
    const now = await chainNow(connection);
    await program.methods
      .initializePoll(
        new anchor.BN(pollId.toString()), Array.from(hexToBytes32(root)),
        new anchor.BN(await depositFor(connection, identities.length)),
        new anchor.BN(now + 3600), new anchor.BN(now + 7200), opts.manual,
      )
      .accounts({ authority: organizer.publicKey, poll: pda } as any)
      .rpc();
    return { pda, root, leaves, identities };
  }

  const vote = (p: Poll, i: number, v: 0 | 1) =>
    prepareVote({ hash, identity: p.identities[i], leaves: p.leaves, pollPda: p.pda, onChainRoot: p.root, vote: v });

  /** cast_vote bezposrednio (bez relayera) — do atakow, ktore relayer i tak by przepuscil do symulacji. */
  const castDirect = (prog: Program, p: Poll, proof: VoteProof, root: bigint = p.root) =>
    prog.methods
      .castVote(Array.from(proof.proofBytes), Array.from(proof.nullifier),
        Array.from(hexToBytes32(root)), Array.from(proof.voteCommitment))
      .accounts({
        payer: prog.provider.publicKey!, poll: p.pda,
        nullifierAccount: nullifierAddress(program.programId, p.pda, proof.nullifier),
      } as any)
      .preInstructions([ComputeBudgetProgram.setComputeUnitLimit({ units: 1_400_000 })])
      .rpc();

  const reveal = (p: Poll, v: number, salt: bigint) =>
    relayReveal(relayer.url, { ...createReceipt(p.pda.toBase58(), v as 0 | 1, salt, {
      proofBytes: new Uint8Array(256), nullifier: new Uint8Array(32),
      merkleRoot: new Uint8Array(32), voteCommitment: new Uint8Array(32),
    }), vote: v as 0 | 1 });

  const stranger = await fundedKeypair(connection);
  const strangerProgram = programFor(connection, stranger);

  try {
    console.log("\nPrzygotowanie: glosowanie A (4 wyborcow, manual_close) i glosowanie B z tymi samymi wyborcami.");
    const A = await openPoll({ manual: true });
    const B = await openPoll({ manual: true, identities: A.identities });
    const alicja = await vote(A, 0, 1);
    await relayVote(relayer.url, A.pda, alicja.proof);
    console.log("Alicja oddala uczciwy glos w A przez relayera.");

    // ---------------- faza glosowania ----------------
    await attack("Podwojny glos: Alicja wysyla ten sam dowod drugi raz", /already in use/, () =>
      relayVote(relayer.url, A.pda, alicja.proof));

    await attack("Podwojny glos przez nullifier + r (ta sama liczba dla krzywej, inny adres konta)", /PublicInputOutOfField/, () => {
      // r * P = 0, wiec dowod z nullifier + r przechodzi weryfikacje parowaniem;
      // surowe bajty to jednak inny seed PDA nullifiera — bez sprawdzenia < r byloby to drugie konto
      const shifted = hexToBytes32(BigInt("0x" + hex(alicja.proof.nullifier)) + FIELD_R);
      return castDirect(program, A, { ...alicja.proof, nullifier: shifted });
    });

    await attack("Osoba spoza listy: wlasny klucz + cudza sciezka w drzewie", /Error in template|Assert Failed|constraint/i, async () => {
      const outsider = createVoterIdentity(hash);
      const { path: merklePath, indices } = MerkleTree.fromLeaves(TREE_LEVELS, hash, A.leaves).getMerklePath(1);
      // Obwod nie pozwala nawet wygenerowac dowodu — sciezka nie prowadzi do roota
      await generateVoteProof({
        priv_key: outsider.privKey.toString(), vote: "1", salt: generatePrivKey().toString(),
        merkle_path: merklePath.map(String), merkle_indices: indices.map(String),
        merkle_root: A.root.toString(), vote_id: voteIdFromPoll(A.pda).toString(),
      });
    });

    await attack("Podrobiony dowod: zmieniony jeden bajt prawdziwego dowodu", /InvalidProof|CryptoError/, async () => {
      const bartek = await vote(A, 1, 1);
      const forged = new Uint8Array(bartek.proof.proofBytes);
      forged[200] ^= 0x01;
      await relayVote(relayer.url, A.pda, { ...bartek.proof, proofBytes: forged });
    });

    await attack("Przeniesienie glosu: dowod Celiny z glosowania A wyslany do B (ten sam root!)", /InvalidProof/, async () => {
      const celina = await vote(A, 2, 0);
      await castDirect(program, B, celina.proof);
    });

    await attack("Falszywa lista wyborcow: dowod z innym merkle_root niz w glosowaniu", /InvalidMerkleRoot/, async () => {
      const daniel = await vote(A, 3, 1);
      await castDirect(program, A, daniel.proof, A.root + BigInt(1));
    });

    await attack("Obcy portfel probuje zakonczyc glosowanie organizatora", /ConstraintSeeds/, () =>
      strangerProgram.methods.endVoting().accounts({ authority: stranger.publicKey, poll: A.pda } as any).rpc());

    await attack("Ujawnienie glosu w trakcie glosowania", /jeszcze trwa|VotingNotEnded/, () =>
      reveal(A, 1, alicja.salt));

    await attack("Organizator bez manual_close probuje skrocic glosowanie", /ManualCloseDisabled/, async () => {
      const strict = await openPoll({ manual: false });
      await program.methods.endVoting().accounts({ authority: organizer.publicKey, poll: strict.pda } as any).rpc();
    });

    // ---------------- faza ujawniania ----------------
    await program.methods.endVoting().accounts({ authority: organizer.publicKey, poll: A.pda } as any).rpc();
    await waitForChainTime(connection, (await program.account.poll.fetch(A.pda)).votingEndsAt.toNumber());
    console.log("\nOrganizator zakonczyl glosowanie A — faza ujawniania.");

    await attack("Glos oddany po zakonczeniu glosowania", /VotingEnded|zakonczylo/, async () => {
      const bartek = await vote(A, 1, 1);
      await relayVote(relayer.url, A.pda, bartek.proof);
    });

    await attack("Zmiana zdania przy ujawnianiu: salt Alicji, ale odwrocony glos", /CommitmentNotFound/, () =>
      reveal(A, 0, alicja.salt));

    await attack("Ujawnienie cudzego glosu bez znajomosci saltu (zgadywanie)", /CommitmentNotFound/, () =>
      reveal(A, 1, generatePrivKey()));

    await reveal(A, 1, alicja.salt);
    console.log("\nAlicja uczciwie ujawnila swoj glos (ZA).");

    await attack("Ponowne ujawnienie tego samego glosu (podwojne liczenie)", /CommitmentNotFound/, () =>
      reveal(A, 1, alicja.salt));

    await attack("Finalizacja przed koncem ujawniania", /RevealNotEnded/, () =>
      strangerProgram.methods.finalizePoll()
        .accounts({ caller: stranger.publicKey, poll: A.pda, authority: organizer.publicKey } as any).rpc());

    // ---------------- po finalizacji ----------------
    await program.methods.endReveal().accounts({ authority: organizer.publicKey, poll: A.pda } as any).rpc();
    await waitForChainTime(connection, (await program.account.poll.fetch(A.pda)).revealEndsAt.toNumber());

    // has_one = authority (sprawdzane przed address) odrzuca zly adres jako pierwsze
    await attack("Finalizacja z przekierowaniem pieniedzy na portfel atakujacego", /ConstraintHasOne|ConstraintAddress|address constraint/i, () =>
      strangerProgram.methods.finalizePoll()
        .accounts({ caller: stranger.publicKey, poll: A.pda, authority: stranger.publicKey } as any).rpc());

    await strangerProgram.methods.finalizePoll()
      .accounts({ caller: stranger.publicKey, poll: A.pda, authority: organizer.publicKey } as any).rpc();
    console.log("\nGlosowanie A sfinalizowane (przez obcy portfel — pieniadze i tak trafily do organizatora).");

    await attack("Ponowne uzycie numeru sfinalizowanego glosowania (powtorka starych dowodow)", /already in use/, async () => {
      const id = (await program.account.poll.fetch(A.pda)).pollId;
      const now = await chainNow(connection);
      await program.methods
        .initializePoll(id, Array.from(hexToBytes32(A.root)), new anchor.BN(0),
          new anchor.BN(now + 3600), new anchor.BN(now + 7200), true)
        .accounts({ authority: organizer.publicKey, poll: A.pda } as any)
        .rpc();
    });

    await attack("Sprzatanie: proba zamkniecia nullifiera z INNEGO glosowania", /InvalidNullifierAccount/, async () => {
      const daniel = await vote(B, 3, 1);
      await relayVote(relayer.url, B.pda, daniel.proof);
      await closeAllNullifiers(program, A.pda, organizer.publicKey, [
        nullifierAddress(program.programId, B.pda, daniel.proof.nullifier),
      ]);
    });

    // ---------------- podsumowanie ----------------
    console.log("\n==========================================");
    console.log(` Odrzucone ataki: ${blocked}/${attempted}`);
    console.log("==========================================");
    console.log(`Glos Alicji w A: commitment 0x${hex(alicja.proof.voteCommitment).slice(0, 12)}..., ` +
      `wynik A: ZA ${(await program.account.poll.fetch(A.pda)).votesYes.toString()}`);
    if (blocked !== attempted) process.exitCode = 1;
  } finally {
    await relayer.close();
    await terminateSnarkjs();
  }
}

main().catch((err) => {
  console.error("\nBlad:", err.message ?? err);
  process.exit(1);
});
