/**
 * wallet.tsx — portfel ORGANIZATORA (wyborca portfela nie potrzebuje — placi relayer).
 *
 *   - Phantom / Solflare (rozszerzenie przegladarki),
 *   - portfel deweloperski (tylko localnet): klucz w localStorage tej przegladarki,
 *     zasilany airdropem — zeby na prezentacji nie konfigurowac rozszerzen.
 */

import { createContext, ReactNode, useCallback, useContext, useEffect, useState } from "react";
import { Keypair, LAMPORTS_PER_SOL, PublicKey, Transaction, VersionedTransaction } from "@solana/web3.js";
import { connection, WalletLike } from "./chain";
import { IS_LOCALNET } from "./config";

const DEV_KEY = "zkvote.devwallet.v1";

type Kind = "dev" | "injected";

interface InjectedProvider {
  publicKey?: PublicKey | null;
  connect(): Promise<{ publicKey: PublicKey } | void>;
  disconnect?(): Promise<void>;
  signTransaction<T>(tx: T): Promise<T>;
  signAllTransactions<T>(txs: T[]): Promise<T[]>;
}

function injectedProvider(): { name: string; provider: InjectedProvider } | null {
  const w = window as any;
  if (w.phantom?.solana?.isPhantom) return { name: "Phantom", provider: w.phantom.solana };
  if (w.solflare?.isSolflare) return { name: "Solflare", provider: w.solflare };
  if (w.solana?.connect) return { name: "Portfel", provider: w.solana };
  return null;
}

function devWallet(): WalletLike {
  let kp: Keypair;
  const stored = localStorage.getItem(DEV_KEY);
  if (stored) {
    kp = Keypair.fromSecretKey(Uint8Array.from(JSON.parse(stored)));
  } else {
    kp = Keypair.generate();
    localStorage.setItem(DEV_KEY, JSON.stringify(Array.from(kp.secretKey)));
  }
  const sign = <T extends Transaction | VersionedTransaction>(tx: T): T => {
    if (tx instanceof VersionedTransaction) tx.sign([kp]);
    else (tx as Transaction).partialSign(kp);
    return tx;
  };
  return {
    publicKey: kp.publicKey,
    signTransaction: async (tx) => sign(tx),
    signAllTransactions: async (txs) => txs.map(sign),
  };
}

interface WalletState {
  wallet: WalletLike | null;
  kind: Kind | null;
  name: string | null;
  balance: number | null;
  injectedName: string | null;
  connectDev(): void;
  connectInjected(): Promise<void>;
  disconnect(): void;
  airdrop(): Promise<void>;
  refreshBalance(): Promise<void>;
}

const Ctx = createContext<WalletState | null>(null);

export function WalletProvider({ children }: { children: ReactNode }) {
  const [wallet, setWallet] = useState<WalletLike | null>(null);
  const [kind, setKind] = useState<Kind | null>(null);
  const [name, setName] = useState<string | null>(null);
  const [balance, setBalance] = useState<number | null>(null);
  const injected = injectedProvider();

  const refreshBalance = useCallback(async () => {
    if (!wallet) return setBalance(null);
    try {
      setBalance(await connection.getBalance(wallet.publicKey));
    } catch {
      setBalance(null);
    }
  }, [wallet]);

  useEffect(() => {
    refreshBalance();
    const t = setInterval(refreshBalance, 10_000);
    return () => clearInterval(t);
  }, [refreshBalance]);

  const value: WalletState = {
    wallet, kind, name, balance,
    injectedName: injected?.name ?? null,
    connectDev() {
      if (!IS_LOCALNET) throw new Error("Portfel deweloperski działa tylko na lokalnym walidatorze");
      setWallet(devWallet());
      setKind("dev");
      setName("Portfel deweloperski");
    },
    async connectInjected() {
      if (!injected) throw new Error("Nie znaleziono rozszerzenia portfela (Phantom, Solflare)");
      const r = await injected.provider.connect();
      const pk = (r && "publicKey" in r ? r.publicKey : injected.provider.publicKey) as PublicKey;
      const p = injected.provider;
      setWallet({
        publicKey: new PublicKey(pk.toString()),
        signTransaction: (tx) => p.signTransaction(tx),
        signAllTransactions: (txs) => p.signAllTransactions(txs),
      });
      setKind("injected");
      setName(injected.name);
    },
    disconnect() {
      if (kind === "injected") injected?.provider.disconnect?.();
      setWallet(null);
      setKind(null);
      setName(null);
    },
    async airdrop() {
      if (!wallet) return;
      const sig = await connection.requestAirdrop(wallet.publicKey, 2 * LAMPORTS_PER_SOL);
      await connection.confirmTransaction(sig, "confirmed");
      await refreshBalance();
    },
    refreshBalance,
  };

  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useWallet(): WalletState {
  const v = useContext(Ctx);
  if (!v) throw new Error("WalletProvider");
  return v;
}
