/**
 * chain.ts — weryfikacja, ze glosowanie zalozone na lancuchu odpowiada temu w aplikacji.
 *
 * Organizator zaklada konto Poll swoim portfelem (serwer nie ma kluczy). Zanim
 * serwer oznaczy glosowanie jako otwarte, sprawdza na lancuchu, ze:
 *   - konto istnieje i nalezy do programu,
 *   - adres to PDA [poll, authority, poll_id] (czyli naprawde to konto),
 *   - merkle_root = root drzewa z DOKLADNIE tej listy lisci, ktora zamrozil serwer.
 * Inaczej organizator moglby otworzyc glosowanie z inna lista wyborcow niz ta,
 * ktora widza uczestnicy w aplikacji.
 */

import { Connection, Keypair, PublicKey } from "@solana/web3.js";
import { MerkleTree } from "../scripts/merkle-tree";
import { TREE_LEVELS } from "../scripts/generate-proof";
import { getPoseidonHasher } from "../scripts/poseidon";
import { pollAddress } from "../scripts/poll-address";
import { programFor } from "../scripts/client";

export interface OpenedPoll {
  authority: string;
  chainPollId: string;
  votingEndsAt: number;
  revealEndsAt: number;
  manualClose: boolean;
}

export interface ChainVerifier {
  verifyOpenedPoll(pollPda: string, leaves: bigint[]): Promise<OpenedPoll>;
}

export class VerificationError extends Error {}

export async function rootOf(leaves: bigint[]): Promise<bigint> {
  return MerkleTree.fromLeaves(TREE_LEVELS, await getPoseidonHasher(), leaves).getRoot();
}

export function solanaVerifier(rpcUrl: string): ChainVerifier {
  const connection = new Connection(rpcUrl, "confirmed");
  const program = programFor(connection, Keypair.generate()); // tylko odczyt

  return {
    async verifyOpenedPoll(pollPdaStr, leaves) {
      let pollPda: PublicKey;
      try {
        pollPda = new PublicKey(pollPdaStr);
      } catch {
        throw new VerificationError("Niepoprawny adres glosowania");
      }
      // Transakcja otwarcia mogla wlasnie trafic do bloku — stan "confirmed" pojawia
      // sie z kilkusetmilisekundowym opoznieniem, wiec chwile ponawiamy odczyt.
      let acc = await program.account.poll.fetchNullable(pollPda);
      for (let i = 0; !acc && i < 15; i++) {
        await new Promise((r) => setTimeout(r, 400));
        acc = await program.account.poll.fetchNullable(pollPda);
      }
      if (!acc) throw new VerificationError("Na lancuchu nie ma takiego glosowania");

      const expectedPda = pollAddress(program.programId, acc.authority, BigInt(acc.pollId.toString()));
      if (!expectedPda.equals(pollPda)) throw new VerificationError("Adres nie jest kontem Poll tego organizatora");

      const onChainRoot = BigInt("0x" + Buffer.from(acc.merkleRoot as number[]).toString("hex"));
      if (onChainRoot !== (await rootOf(leaves))) {
        throw new VerificationError("Root na lancuchu nie zgadza sie z lista uczestnikow w aplikacji");
      }
      if (acc.finalized) throw new VerificationError("Glosowanie jest juz sfinalizowane");

      return {
        authority: acc.authority.toBase58(),
        chainPollId: acc.pollId.toString(),
        votingEndsAt: acc.votingEndsAt.toNumber(),
        revealEndsAt: acc.revealEndsAt.toNumber(),
        manualClose: acc.manualClose,
      };
    },
  };
}
