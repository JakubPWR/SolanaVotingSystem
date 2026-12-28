/**
 * full-poll.ts — deterministyczne, PRAWIE pelne glosowanie do testow limitu 64 glosow.
 *
 * Oddanie 64 prawdziwych glosow w tescie oznaczaloby 64 dowody ZK. Zamiast tego
 * walidator wczytuje przy starcie gotowe konto Poll z 63 zajetymi miejscami
 * (tests/fixtures/poll-63.json, podpiete w Anchor.toml), a test oddaje prawdziwy
 * glos nr 64 i sprawdza odrzucenie glosu nr 65.
 *
 * Wszystko liczy sie ze stalych ziaren, wiec plik da sie odtworzyc co do bajtu:
 *   npm run fixture:poll
 * Klucze sa jawne — sluza WYLACZNIE do testow lokalnych.
 */

import * as anchor from "@coral-xyz/anchor";
import * as crypto from "crypto";
import * as fs from "fs";
import * as path from "path";
import { MerkleTree, TREE_LEVELS, hexToBytes32 } from "../../scripts/generate-proof";
import { getPoseidonHasher } from "../../scripts/poseidon";
import { computeLeaf, VoterIdentity } from "../../scripts/voter";
import { pollAddress } from "../../scripts/poll-address";

export const PROGRAM_ID = new anchor.web3.PublicKey("77a9TuzmmD3LcGZejz6YZ2N3SEskn7z97dHUcWvZjhk6");
export const FIXTURE = path.join(__dirname, "..", "fixtures", "poll-63.json");
export const MAX_VOTES = 64;
const POLL_ID = BigInt(63);
/** 2100-01-01 — glosowanie z pliku jest zawsze otwarte. */
const VOTING_ENDS_AT = 4_102_444_800;
const POLL_LEN = 2183; // = Poll::LEN

const sha = (label: string) => crypto.createHash("sha256").update(label).digest();
/** 31 bajtow < r — poprawny element pola. */
const field = (label: string) => BigInt("0x" + sha(label).subarray(0, 31).toString("hex"));

export async function almostFullPoll() {
  const hash = await getPoseidonHasher();
  const organizer = anchor.web3.Keypair.fromSeed(sha("voting-zk test: organizator poll-63"));
  const voters: VoterIdentity[] = Array.from({ length: MAX_VOTES }, (_, i) => {
    const privKey = field(`voting-zk test: wyborca ${i}`);
    return { privKey, leaf: computeLeaf(privKey, hash) };
  });
  const leaves = voters.map((v) => v.leaf);
  const root = MerkleTree.fromLeaves(TREE_LEVELS, hash, leaves).getRoot();
  const commitments = Array.from({ length: MAX_VOTES - 1 }, (_, i) =>
    hexToBytes32(hash([BigInt(i % 2), field(`voting-zk test: salt ${i}`)]))
  );
  return {
    organizer, voters, leaves, root, commitments,
    rootBytes: Array.from(hexToBytes32(root)),
    pollId: POLL_ID,
    pollPda: pollAddress(PROGRAM_ID, organizer.publicKey, POLL_ID),
    votingEndsAt: VOTING_ENDS_AT,
    revealEndsAt: VOTING_ENDS_AT + 3600,
    manualClose: true,
  };
}

/** Konto Poll w ukladzie bajtow jak w programs/voting-zk/src/state.rs. */
async function buildFixture() {
  const p = await almostFullPoll();
  const u64 = (n: bigint | number) => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(n)); return b; };
  const [, bump] = anchor.web3.PublicKey.findProgramAddressSync(
    [Buffer.from("poll"), p.organizer.publicKey.toBuffer(), u64(p.pollId)], PROGRAM_ID);
  const len = Buffer.alloc(4); len.writeUInt32LE(p.commitments.length);
  const body = Buffer.concat([
    sha("account:Poll").subarray(0, 8),
    p.organizer.publicKey.toBuffer(), u64(p.pollId), Buffer.from(p.rootBytes),
    len, ...p.commitments.map((c) => Buffer.from(c)),
    u64(p.commitments.length), u64(0), u64(0), u64(0),       // total_votes, yes, no, revealed
    u64(p.votingEndsAt), u64(p.revealEndsAt),
    Buffer.from([1, 0, bump]),                               // manual_close, finalized, bump
  ]);
  const data = Buffer.concat([body, Buffer.alloc(POLL_LEN - body.length)]);
  return {
    pubkey: p.pollPda.toBase58(),
    account: {
      lamports: 1_000_000_000,
      data: [data.toString("base64"), "base64"],
      owner: PROGRAM_ID.toBase58(),
      executable: false,
      rentEpoch: 0,
      space: POLL_LEN,
    },
  };
}

if (require.main === module) {
  buildFixture().then((f) => {
    fs.mkdirSync(path.dirname(FIXTURE), { recursive: true });
    fs.writeFileSync(FIXTURE, JSON.stringify(f, null, 2) + "\n");
    console.log(`Zapisano ${FIXTURE}\nadres konta: ${f.pubkey}`);
  });
}
