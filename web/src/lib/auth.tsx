/**
 * auth.tsx — konto i sejf.
 *
 * Klucz sejfu (vaultKey) zyje TYLKO w pamieci karty. Po odswiezeniu strony sesja
 * (ciasteczko) trwa, ale sejf jest zablokowany — trzeba ponownie podac haslo.
 * Celowo: klucz do kluczy ZK nie jest nigdzie zapisywany.
 */

import { createContext, ReactNode, useCallback, useContext, useEffect, useState } from "react";
import { api, User } from "./api";
import { deriveKeys, randomHex } from "./kdf";
import { loadVault, updateVault, VaultData } from "./vault";

interface AuthState {
  /** undefined = jeszcze sprawdzamy sesje */
  user: User | null | undefined;
  vault: VaultData | null;
  unlocked: boolean;
  register(username: string, password: string): Promise<void>;
  login(username: string, password: string): Promise<void>;
  unlock(password: string): Promise<void>;
  logout(): Promise<void>;
  updateVault(mutate: (d: VaultData) => void): Promise<VaultData>;
  reloadVault(): Promise<void>;
}

const Ctx = createContext<AuthState | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null | undefined>(undefined);
  const [vaultKey, setVaultKey] = useState<CryptoKey | null>(null);
  const [vault, setVault] = useState<VaultData | null>(null);

  useEffect(() => {
    api.get<User>("/api/me").then(setUser).catch(() => setUser(null));
  }, []);

  async function signIn(username: string, password: string) {
    const params = await api.post<{ kdfSalt: string; iterations: number }>("/api/auth/params", { username });
    const keys = await deriveKeys(password, params.kdfSalt, params.iterations);
    const u = await api.post<User>("/api/auth/login", { username, authKey: keys.authKeyHex });
    const { data } = await loadVault(keys.vaultKey);
    setVaultKey(keys.vaultKey);
    setVault(data);
    setUser(u);
  }

  const value: AuthState = {
    user,
    vault,
    unlocked: vaultKey !== null,

    async register(username, password) {
      const kdfSalt = randomHex(16);
      const keys = await deriveKeys(password, kdfSalt, 600_000);
      const u = await api.post<User>("/api/auth/register", { username, kdfSalt, authKey: keys.authKeyHex });
      setVaultKey(keys.vaultKey);
      setVault({ v: 1, polls: {} });
      setUser(u);
    },

    login: signIn,

    /** Ponowne logowanie tym samym haslem — weryfikuje haslo i odtwarza klucz sejfu. */
    async unlock(password) {
      if (!user) throw new Error("Brak sesji");
      await signIn(user.username, password);
    },

    async logout() {
      await api.post("/api/auth/logout").catch(() => {});
      setVaultKey(null);
      setVault(null);
      setUser(null);
      // zwalnia workery snarkjs, jesli byly zaladowane
      const curve = (globalThis as any).curve_bn128;
      if (curve) await curve.terminate();
    },

    updateVault: useCallback(async (mutate) => {
      if (!vaultKey) throw new Error("Sejf jest zablokowany — podaj hasło");
      const data = await updateVault(vaultKey, mutate);
      setVault(data);
      return data;
    }, [vaultKey]),

    async reloadVault() {
      if (!vaultKey) return;
      setVault((await loadVault(vaultKey)).data);
    },
  };

  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useAuth(): AuthState {
  const v = useContext(Ctx);
  if (!v) throw new Error("AuthProvider");
  return v;
}
