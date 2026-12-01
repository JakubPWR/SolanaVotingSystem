/**
 * zk.ts — kryptografia wyborcy, liczona WYLACZNIE w przegladarce.
 *
 * Klucz prywatny (priv_key) i salt nigdy nie opuszczaja przegladarki w postaci jawnej:
 *   - do serwera idzie tylko lisc = Poseidon(priv_key),
 *   - do relayera tylko dowod, nullifier i commitment,
 *   - przy ujawnieniu (vote, salt) — to i tak staje sie publiczne na lancuchu.
 */

import { PublicKey } from "@solana/web3.js";
import { groth16 } from "snarkjs";
import wasmUrl from "@circuits/vote.wasm?url";
import zkeyUrl from "@circuits/vote.zkey?url";
import { MerkleTree } from "@shared/merkle-tree";
import { getPoseidonHasher } from "@shared/poseidon";
import { serializeGroth16Proof, hexToBytes32 } from "@shared/proof-format";
import { TREE_LEVELS } from "@shared/circuit-params";
import { voteIdFromPoll } from "@shared/vote-id";
import type { VoteProof } from "@shared/generate-proof";

export { getPoseidonHasher };

/** 31 losowych bajtow < 2^248 < r — zawsze poprawny element pola BN254. */
export function generatePrivKey(): bigint {
  const b = crypto.getRandomValues(new Uint8Array(31));
  return BigInt("0x" + Array.from(b).map((x) => x.toString(16).padStart(2, "0")).join(""));
}

export async function computeLeaf(privKey: bigint): Promise<bigint> {
  return (await getPoseidonHasher())([privKey]);
}

export async function rootOf(leaves: bigint[]): Promise<bigint> {
  return MerkleTree.fromLeaves(TREE_LEVELS, await getPoseidonHasher(), leaves).getRoot();
}

const toHex32 = (x: bigint) => Array.from(hexToBytes32(x)).map((b) => b.toString(16).padStart(2, "0")).join("");

/**
 * Generuje dowod glosu. Sciezke liczy LOKALNIE z publicznej listy lisci — nie pyta
 * nikogo o swoja pozycje w drzewie — i sprawdza, ze lista daje root z lancucha.
 */
export async function proveVote(opts: {
  privKey: bigint;
  leaves: bigint[];
  onChainRoot: bigint;
  pollPda: PublicKey;
  vote: 0 | 1;
  /** Przy ponownej probie wyslania uzywamy tego samego saltu (ten sam commitment). */
  salt?: bigint;
}): Promise<{ proof: VoteProof; salt: bigint; saltHex: string }> {
  const hash = await getPoseidonHasher();
  const tree = MerkleTree.fromLeaves(TREE_LEVELS, hash, opts.leaves);
  if (tree.getRoot() !== opts.onChainRoot) {
    throw new Error("Lista uczestników z serwera nie zgadza się z rootem na łańcuchu — nie głosuj, zgłoś to organizatorowi.");
  }
  const index = tree.indexOf(hash([opts.privKey]));
  if (index < 0) throw new Error("Twojego klucza nie ma na liście uczestników tego głosowania.");
  const { path, indices } = tree.getMerklePath(index);
  const salt = opts.salt ?? generatePrivKey();

  const { proof, publicSignals } = await groth16.fullProve(
    {
      priv_key:       opts.privKey.toString(),
      vote:           String(opts.vote),
      salt:           salt.toString(),
      merkle_path:    path.map(String),
      merkle_indices: indices.map(String),
      merkle_root:    opts.onChainRoot.toString(),
      vote_id:        voteIdFromPoll(opts.pollPda).toString(),
    },
    wasmUrl,
    zkeyUrl
  );

  // publicSignals = [nullifier, vote_commitment, merkle_root, vote_id]
  const [nullifierStr, commitmentStr] = publicSignals as string[];
  return {
    proof: {
      proofBytes:     serializeGroth16Proof(proof),
      nullifier:      hexToBytes32(BigInt(nullifierStr)),
      merkleRoot:     hexToBytes32(opts.onChainRoot),
      voteCommitment: hexToBytes32(BigInt(commitmentStr)),
    },
    salt,
    saltHex: toHex32(salt),
  };
}

/** Zwalnia workery snarkjs (np. przy wylogowaniu). */
export async function releaseProver() {
  const curve = (globalThis as any).curve_bn128;
  if (curve) await curve.terminate();
}
