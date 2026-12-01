import { FormEvent, ReactNode, useCallback, useEffect, useState } from "react";
import { LAMPORTS_PER_SOL } from "@solana/web3.js";
import { formatTs, relativeTime, Phase } from "@shared/poll-phase";
import { errorReason } from "../lib/chain";
import { ApiError } from "../lib/api";
import { useWallet } from "../lib/wallet";
import { useAuth } from "../lib/auth";
import { IS_LOCALNET } from "../lib/config";

export const sol = (lamports: number) => {
  const v = lamports / LAMPORTS_PER_SOL;
  return `${v === 0 || v >= 0.001 ? v.toFixed(4) : v.toFixed(6)} SOL`;
};

export function messageOf(e: unknown): string {
  if (e instanceof ApiError) return e.message;
  return errorReason(e);
}

/** Akcja z blokada przycisku i komunikatem bledu. */
export function useAction() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const run = useCallback(async (fn: () => Promise<unknown>) => {
    setBusy(true);
    setError(null);
    try {
      await fn();
    } catch (e) {
      console.error(e);
      setError(messageOf(e));
    } finally {
      setBusy(false);
    }
  }, []);
  return { busy, error, setError, run };
}

export function ErrorBox({ error }: { error: string | null }) {
  return error ? <div className="alert err" role="alert">{error}</div> : null;
}

export function Busy({ busy, children }: { busy: boolean; children: ReactNode }) {
  return <>{busy && <span className="spinner" aria-hidden />}{children}</>;
}

/** Odswiezany co sekunde zegar (czas lancucha przesuwany o uplyw czasu lokalnego). */
export function useTicker(baseNow: number | undefined) {
  const [offset, setOffset] = useState(0);
  useEffect(() => {
    setOffset(0);
    const start = Date.now();
    const t = setInterval(() => setOffset(Math.floor((Date.now() - start) / 1000)), 1000);
    return () => clearInterval(t);
  }, [baseNow]);
  return baseNow === undefined ? undefined : baseNow + offset;
}

export function Deadline({ label, ts, now }: { label: string; ts: number; now: number }) {
  return (
    <div>
      <div className="muted small">{label}</div>
      <div><strong>{relativeTime(ts, now)}</strong> <span className="muted small">({formatTs(ts)})</span></div>
    </div>
  );
}

const PHASES: { key: Phase; label: string }[] = [
  { key: "voting", label: "Głosowanie" },
  { key: "reveal", label: "Ujawnianie" },
  { key: "ended", label: "Czeka na finalizację" },
  { key: "finalized", label: "Wynik ostateczny" },
];

export function PhaseTimeline({ phase }: { phase: Phase | "draft" | "frozen" }) {
  const order = ["draft", "frozen", ...PHASES.map((p) => p.key)];
  const idx = order.indexOf(phase);
  const all = [{ key: "draft", label: "Przygotowanie" }, ...PHASES];
  return (
    <div className="phases" aria-label="Etap głosowania">
      {all.map((p) => {
        const i = order.indexOf(p.key);
        const cls = (p.key === phase || (phase === "frozen" && p.key === "draft")) ? "now" : i < idx ? "done" : "";
        return <span key={p.key} className={cls}>{p.label}</span>;
      })}
    </div>
  );
}

export function Results({ yes, no, total, final }: { yes: number; no: number; total: number; final: boolean }) {
  const unrevealed = total - yes - no;
  const counted = yes + no;
  return (
    <div className="stack">
      <div className="results">
        <div className="tile"><div className="num" style={{ color: "var(--ok)" }}>{yes}</div><div className="muted">ZA</div></div>
        <div className="tile"><div className="num" style={{ color: "var(--err)" }}>{no}</div><div className="muted">PRZECIW</div></div>
        <div className="tile"><div className="num">{unrevealed}</div><div className="muted">nieujawnione</div></div>
      </div>
      {counted > 0 && (
        <div className="bar" aria-hidden>
          <div className="yes" style={{ width: `${(yes / counted) * 100}%` }} />
          <div className="no" style={{ width: `${(no / counted) * 100}%` }} />
        </div>
      )}
      <p className="muted small">
        {final ? "Wynik ostateczny — zapisany na łańcuchu na stałe." : "Wynik może się jeszcze zmienić, dopóki trwa ujawnianie."}
        {unrevealed > 0 && " Głosy nieujawnione nie są liczone."}
      </p>
    </div>
  );
}

/** Portfel organizatora: Phantom/Solflare albo portfel deweloperski (localnet). */
export function WalletBox() {
  const w = useWallet();
  const { busy, error, run } = useAction();
  if (w.wallet) {
    return (
      <div className="card stack">
        <div className="row">
          <strong>{w.name}</strong>
          <span className="badge ok">podłączony</span>
          <span className="spacer" style={{ flex: 1 }} />
          <button onClick={w.disconnect}>Odłącz</button>
        </div>
        <div className="mono">{w.wallet.publicKey.toBase58()}</div>
        <div className="row">
          <span>Saldo: <strong>{w.balance === null ? "—" : sol(w.balance)}</strong></span>
          {IS_LOCALNET && (
            <button disabled={busy} onClick={() => run(w.airdrop)}><Busy busy={busy}>Airdrop 2 SOL</Busy></button>
          )}
        </div>
        <ErrorBox error={error} />
      </div>
    );
  }
  return (
    <div className="card stack">
      <h3>Portfel organizatora</h3>
      <p className="muted small">
        Portfel podpisuje założenie głosowania, wpłaca depozyt na koszty relayera i kończy fazy.
        Wyborcy portfela nie potrzebują.
      </p>
      <div className="row">
        <button className="primary" disabled={!w.injectedName || busy}
          onClick={() => run(w.connectInjected)}>
          {w.injectedName ? `Połącz ${w.injectedName}` : "Brak Phantom / Solflare"}
        </button>
        {IS_LOCALNET && <button onClick={() => run(async () => w.connectDev())}>Portfel deweloperski</button>}
      </div>
      {IS_LOCALNET && (
        <p className="muted small">Portfel deweloperski trzyma klucz w tej przeglądarce — tylko do lokalnego walidatora.</p>
      )}
      <ErrorBox error={error} />
    </div>
  );
}

/** Prosba o haslo, gdy sesja trwa, ale sejf jest zablokowany (po odswiezeniu strony). */
export function UnlockVault() {
  const { user, unlock } = useAuth();
  const [password, setPassword] = useState("");
  const { busy, error, run } = useAction();
  const submit = (e: FormEvent) => {
    e.preventDefault();
    run(() => unlock(password));
  };
  return (
    <form className="card stack narrow" onSubmit={submit}>
      <h2>Odblokuj sejf</h2>
      <p className="muted small">
        Twoje klucze do głosowań są zaszyfrowane hasłem, którego serwer nie zna.
        Po odświeżeniu strony podaj hasło ponownie, <strong>{user?.username}</strong>.
      </p>
      <label>Hasło<input type="password" autoFocus autoComplete="current-password" value={password}
        onChange={(e) => setPassword(e.target.value)} /></label>
      <ErrorBox error={error} />
      <button className="primary" disabled={busy || !password}><Busy busy={busy}>Odblokuj</Busy></button>
    </form>
  );
}
