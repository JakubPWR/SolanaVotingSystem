import { FormEvent, useCallback, useEffect, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { PublicKey } from "@solana/web3.js";
import { api, PollView } from "../lib/api";
import { useAuth } from "../lib/auth";
import { useWallet } from "../lib/wallet";
import {
  ChainState, depositFor, endPhase, fetchChainState, finalizeOnChain, openPollOnChain,
} from "../lib/chain";
import { MAX_PARTICIPANTS } from "../lib/config";
import { castVote, registerKey, revealVote } from "../lib/voter";
import {
  Busy, Deadline, ErrorBox, PhaseTimeline, Results, UnlockVault, WalletBox, messageOf, sol, useAction, useTicker,
} from "../components/ui";
import { PollForm } from "./PollForm";

const human = (secs: number) =>
  secs % 86400 === 0 ? `${secs / 86400} d` : secs % 3600 === 0 ? `${secs / 3600} h` : `${Math.round(secs / 60)} min`;

export function PollPage() {
  const { id } = useParams<{ id: string }>();
  const [poll, setPoll] = useState<PollView | null>(null);
  const [chain, setChain] = useState<ChainState | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const p = await api.get<PollView>(`/api/polls/${id}`);
      setPoll(p);
      setChain(p.pollPda ? await fetchChainState(p.pollPda) : null);
      setError(null);
    } catch (e) {
      setError(messageOf(e));
    }
  }, [id]);

  useEffect(() => {
    load();
  }, [load]);

  // Po otwarciu odswiezamy stan z lancucha (fazy, liczba glosow, wynik)
  useEffect(() => {
    if (poll?.status !== "open" || chain?.phase === "finalized") return;
    const t = setInterval(load, 4000);
    return () => clearInterval(t);
  }, [poll?.status, chain?.phase, load]);

  const now = useTicker(chain?.now);

  if (error && !poll) return <div className="container"><ErrorBox error={error} /></div>;
  if (!poll) return <div className="container muted">Wczytywanie…</div>;

  const phase = poll.status === "open" ? (chain?.phase ?? "voting") : poll.status;

  return (
    <div className="container stack">
      <div className="stack" style={{ gap: "0.4rem" }}>
        <div className="row">
          <h1 style={{ flex: 1 }}>{poll.title}</h1>
          <span className="badge">{poll.role === "organizer" ? "organizujesz" : `organizator: ${poll.organizer}`}</span>
        </div>
        <p style={{ fontSize: "1.1rem" }}><strong>{poll.question}</strong></p>
        {poll.description && <p className="muted" style={{ whiteSpace: "pre-wrap" }}>{poll.description}</p>}
      </div>

      <PhaseTimeline phase={phase} />
      <ErrorBox error={error} />

      {chain && now !== undefined && (
        <div className="card grid2">
          <Deadline label="Koniec głosowania" ts={chain.poll.votingEndsAt.toNumber()} now={now} />
          <Deadline label="Koniec ujawniania" ts={chain.poll.revealEndsAt.toNumber()} now={now} />
          <div>
            <div className="muted small">Ręczne zamykanie faz</div>
            <strong>{chain.poll.manualClose ? "tak — organizator może zakończyć fazę wcześniej" : "nie — terminy są nienaruszalne"}</strong>
          </div>
          <div>
            <div className="muted small">Oddane głosy</div>
            <strong>{chain.poll.totalVotes.toString()} / {poll.registered}</strong>
          </div>
        </div>
      )}

      {chain && chain.phase !== "voting" && (
        <div className="card">
          <h2>Wynik</h2>
          <Results yes={chain.poll.votesYes.toNumber()} no={chain.poll.votesNo.toNumber()}
            total={chain.poll.totalVotes.toNumber()} final={chain.phase === "finalized"} />
        </div>
      )}

      {poll.me.participant && <VoterPanel poll={poll} chain={chain} reload={load} />}
      {poll.role === "organizer" && <OrganizerPanel poll={poll} chain={chain} reload={load} />}

      {poll.status === "open" && (
        <p className="small"><Link to={`/results/${poll.id}`}>Publiczna strona wyników</Link> — można ją udostępnić bez logowania.</p>
      )}
    </div>
  );
}

// ============================================================
// Wyborca
// ============================================================

function VoterPanel({ poll, chain, reload }: { poll: PollView; chain: ChainState | null; reload(): Promise<void> }) {
  const { vault, unlocked, updateVault } = useAuth();
  const { busy, error, run } = useAction();
  const [step, setStep] = useState<string | null>(null);

  if (!unlocked || !vault) return <UnlockVault />;

  const secrets = vault.polls[poll.id];
  const receipt = secrets?.receipt;
  const voteLabel = (v: 0 | 1) => (v === 1 ? "ZA" : "PRZECIW");

  const doRegister = () => run(async () => {
    await registerKey(poll, vault, updateVault);
    await reload();
  });

  const doVote = (v: 0 | 1) => run(async () => {
    try {
      await castVote(poll, v, vault, updateVault, setStep);
    } finally {
      setStep(null);
    }
    await reload();
  });

  const doReveal = () => run(async () => {
    await revealVote(poll, vault, updateVault);
    await reload();
  });

  let body;
  if (poll.status !== "open") {
    if (!poll.me.registered) {
      body = poll.status === "draft" ? (
        <>
          <p>
            Aby wziąć udział, wygeneruj swój klucz do tego głosowania. Klucz zostanie w Twoim
            zaszyfrowanym sejfie — organizator i serwer dostaną tylko jego skrót (liść drzewa).
          </p>
          <div><button className="primary" disabled={busy} onClick={doRegister}>
            <Busy busy={busy}>{secrets ? "Dokończ rejestrację klucza" : "Wygeneruj klucz i dołącz"}</Busy>
          </button></div>
        </>
      ) : (
        <div className="alert warn">Lista uczestników jest już zamknięta, a nie zarejestrowałeś(-aś) klucza — nie możesz głosować.</div>
      );
    } else {
      body = (
        <div className="alert ok">
          Klucz zarejestrowany. {poll.status === "draft" ? "Czekaj, aż organizator zamknie listę i otworzy głosowanie."
            : "Lista jest zamknięta — czekaj na otwarcie głosowania na łańcuchu."}
        </div>
      );
    }
  } else if (!secrets) {
    body = <div className="alert warn">W Twoim sejfie nie ma klucza do tego głosowania — nie możesz głosować.</div>;
  } else if (!chain) {
    body = <p className="muted">Wczytywanie stanu z łańcucha…</p>;
  } else if (chain.phase === "voting") {
    body = receipt?.castSignature ? (
      <div className="alert ok">
        Głos oddany ({voteLabel(receipt.vote)}). Na łańcuchu widać tylko zaszyfrowany commitment.
        Po zakończeniu głosowania wróć tu i <strong>ujawnij głos</strong> — inaczej nie zostanie policzony.
      </div>
    ) : receipt ? (
      // Paragon zapisuje sie PRZED wyslaniem glosu (voter.ts), wiec w trakcie wysylania
      // paragon bez sygnatury jest normalny — "przerwane" tylko, gdy nic sie nie dzieje.
      busy ? null : (
        <>
          <div className="alert warn">Wysyłanie głosu ({voteLabel(receipt.vote)}) zostało przerwane.</div>
          <div><button className="primary" onClick={() => doVote(receipt.vote)}>
            Dokończ wysyłanie głosu</button></div>
        </>
      )
    ) : (
      <>
        <p>Twój wybór:</p>
        <div className="row">
          <button className="primary big" disabled={busy} onClick={() => doVote(1)}>ZA</button>
          <button className="big" disabled={busy} onClick={() => doVote(0)}>PRZECIW</button>
        </div>
        <p className="muted small">
          Dowód ZK powstaje w Twojej przeglądarce. Głos wysyła relayer — serwer aplikacji nie wie,
          czy i jak głosowałeś(-aś), a na łańcuchu nie ma Twojego portfela.
        </p>
      </>
    );
  } else if (chain.phase === "reveal") {
    body = !receipt?.castSignature ? (
      <p className="muted">Nie oddałeś(-aś) głosu w tym głosowaniu.</p>
    ) : receipt.revealSignature ? (
      <div className="alert ok">Głos ujawniony ({voteLabel(receipt.vote)}) i policzony.</div>
    ) : (
      <>
        <div className="alert warn">Głosowanie zakończone. Ujawnij swój głos, żeby został policzony.</div>
        <div><button className="primary big" disabled={busy} onClick={doReveal}>
          <Busy busy={busy}>Ujawnij mój głos ({voteLabel(receipt.vote)})</Busy></button></div>
      </>
    );
  } else {
    body = !receipt?.castSignature ? <p className="muted">Nie głosowałeś(-aś) w tym głosowaniu.</p>
      : receipt.revealSignature ? <div className="alert ok">Twój głos ({voteLabel(receipt.vote)}) został policzony.</div>
      : <div className="alert warn">Termin ujawnienia minął — Twój głos nie został policzony.</div>;
  }

  return (
    <div className="card stack">
      <h2>Twój głos</h2>
      {body}
      {step && <div className="alert info row"><span className="spinner" />{step}</div>}
      <ErrorBox error={error} />
    </div>
  );
}

// ============================================================
// Organizator
// ============================================================

function OrganizerPanel({ poll, chain, reload }: { poll: PollView; chain: ChainState | null; reload(): Promise<void> }) {
  return (
    <div className="stack">
      {poll.status === "draft" && <DraftSettings poll={poll} reload={reload} />}
      {poll.status !== "open" && <Participants poll={poll} reload={reload} />}
      {poll.status !== "open" && <OpenSection poll={poll} reload={reload} />}
      {poll.status === "open" && chain && <RunSection poll={poll} chain={chain} reload={reload} />}
    </div>
  );
}

function DraftSettings({ poll, reload }: { poll: PollView; reload(): Promise<void> }) {
  const [editing, setEditing] = useState(false);
  const nav = useNavigate();
  const del = useAction();
  if (editing) {
    return (
      <PollForm initial={poll} submitLabel="Zapisz zmiany" onSubmit={async (v) => {
        await api.patch(`/api/polls/${poll.id}`, v);
        setEditing(false);
        await reload();
      }} />
    );
  }
  return (
    <div className="card stack">
      <div className="row">
        <h2 style={{ flex: 1, margin: 0 }}>Ustawienia</h2>
        <button onClick={() => setEditing(true)}>Edytuj</button>
        <button className="danger" disabled={del.busy} onClick={() => del.run(async () => {
          await api.del(`/api/polls/${poll.id}`);
          nav("/");
        })}>Usuń</button>
      </div>
      <div className="grid2 small">
        <div><span className="muted">Czas głosowania:</span> {human(poll.votingSecs)}</div>
        <div><span className="muted">Czas ujawniania:</span> {human(poll.revealSecs)}</div>
        <div><span className="muted">Ręczne zamykanie faz:</span> {poll.manualClose ? "tak" : "nie"}</div>
      </div>
      <ErrorBox error={del.error} />
    </div>
  );
}

function Participants({ poll, reload }: { poll: PollView; reload(): Promise<void> }) {
  const [username, setUsername] = useState("");
  const [copied, setCopied] = useState(false);
  const { busy, error, run } = useAction();
  const inviteUrl = `${location.origin}/join/${poll.inviteCode}`;
  const editable = poll.status === "draft";

  const add = (e: FormEvent) => {
    e.preventDefault();
    run(async () => {
      await api.post(`/api/polls/${poll.id}/participants`, { username: username.trim() });
      setUsername("");
      await reload();
    });
  };

  return (
    <div className="card stack">
      <h2>Uczestnicy ({poll.participants}/{MAX_PARTICIPANTS})</h2>
      {editable && (
        <>
          <form className="row" onSubmit={add}>
            <input placeholder="nazwa użytkownika" value={username} onChange={(e) => setUsername(e.target.value)} />
            <button disabled={busy || !username.trim()}><Busy busy={busy}>Dodaj</Busy></button>
          </form>
          <div className="stack" style={{ gap: "0.3rem" }}>
            <span className="muted small">Albo wyślij link zaproszenia (wymaga konta):</span>
            <div className="row">
              <code style={{ flex: 1 }}>{inviteUrl}</code>
              <button type="button" onClick={async () => {
                await navigator.clipboard.writeText(inviteUrl);
                setCopied(true);
                setTimeout(() => setCopied(false), 1500);
              }}>{copied ? "Skopiowano" : "Kopiuj"}</button>
            </div>
          </div>
        </>
      )}
      <ErrorBox error={error} />
      {(poll.participantsList?.length ?? 0) > 0 ? (
        <table>
          <tbody>
            {poll.participantsList!.map((p) => (
              <tr key={p.userId}>
                <td>{p.username}</td>
                <td>{p.registered ? <span className="badge ok">klucz zarejestrowany</span>
                  : <span className="badge warn">czeka na klucz</span>}</td>
                <td style={{ textAlign: "right" }}>
                  {editable && <button className="danger" disabled={busy} onClick={() => run(async () => {
                    await api.del(`/api/polls/${poll.id}/participants/${p.userId}`);
                    await reload();
                  })}>Usuń</button>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : <p className="muted">Nikt jeszcze nie dołączył.</p>}
      <p className="muted small">
        Uczestnik po dołączeniu generuje klucz w swojej przeglądarce. Ty widzisz tylko, że go zarejestrował.
      </p>
    </div>
  );
}

const PENDING_KEY = (id: string) => `zkvote.pendingOpen.${id}`;

function OpenSection({ poll, reload }: { poll: PollView; reload(): Promise<void> }) {
  const { wallet } = useWallet();
  const { busy, error, run } = useAction();
  const [deposit, setDeposit] = useState<number | null>(null);
  const [pendingPda, setPendingPda] = useState<string | null>(() => localStorage.getItem(PENDING_KEY(poll.id)));

  useEffect(() => {
    depositFor(poll.registered).then(setDeposit).catch(() => setDeposit(null));
  }, [poll.registered]);

  const confirmOpen = async (pda: string) => {
    await api.post(`/api/polls/${poll.id}/open`, { pollPda: pda });
    localStorage.removeItem(PENDING_KEY(poll.id));
    setPendingPda(null);
    await reload();
  };

  const open = () => run(async () => {
    if (!wallet) throw new Error("Podłącz portfel");
    const { leaves } = await api.get<{ leaves: string[] }>(`/api/polls/${poll.id}/leaves`);
    const { rootOf } = await import("../lib/zk");
    const root = await rootOf(leaves.map(BigInt));
    const { pollPda } = await openPollOnChain({
      wallet, root, voters: leaves.length,
      votingSecs: poll.votingSecs, revealSecs: poll.revealSecs, manualClose: poll.manualClose,
    });
    // Gdyby zapis w aplikacji sie nie udal, transakcja juz poszla — zapamietujemy adres
    localStorage.setItem(PENDING_KEY(poll.id), pollPda.toBase58());
    setPendingPda(pollPda.toBase58());
    await confirmOpen(pollPda.toBase58());
  });

  if (poll.status === "draft") {
    return (
      <div className="card stack">
        <h2>Zamknięcie listy</h2>
        <p className="muted small">
          Po zamknięciu nikt nie dołączy ani nie zarejestruje klucza. Osoby bez zarejestrowanego
          klucza ({poll.participants - poll.registered}) nie będą mogły głosować. Listę możesz jeszcze otworzyć,
          dopóki głosowanie nie trafi na łańcuch.
        </p>
        <ErrorBox error={error} />
        <div><button className="primary" disabled={busy || poll.registered === 0}
          onClick={() => run(async () => { await api.post(`/api/polls/${poll.id}/freeze`); await reload(); })}>
          <Busy busy={busy}>Zamknij listę ({poll.registered} z kluczem)</Busy></button></div>
      </div>
    );
  }

  return (
    <div className="stack">
      <WalletBox />
      <div className="card stack">
        <h2>Otwarcie głosowania na łańcuchu</h2>
        <p>
          Twój portfel założy konto głosowania z rootem drzewa {poll.registered} uczestników i wpłaci depozyt
          na koszty relayera: <strong>{deposit === null ? "…" : sol(deposit)}</strong> (większość wróci po finalizacji).
          Od tej chwili listy nie da się zmienić, a czas głosowania ({human(poll.votingSecs)}) zaczyna biec.
        </p>
        {pendingPda && (
          <div className="alert warn stack">
            Transakcja otwarcia została wysłana ({pendingPda.slice(0, 8)}…), ale aplikacja jej nie zapisała.
            <div><button disabled={busy} onClick={() => run(() => confirmOpen(pendingPda))}>Zapisz ponownie</button></div>
          </div>
        )}
        <ErrorBox error={error} />
        <div className="row">
          <button className="primary" disabled={busy || !wallet} onClick={open}>
            <Busy busy={busy}>Otwórz głosowanie</Busy></button>
          <button disabled={busy} onClick={() => run(async () => { await api.post(`/api/polls/${poll.id}/unfreeze`); await reload(); })}>
            Otwórz listę ponownie</button>
        </div>
      </div>
    </div>
  );
}

function RunSection({ poll, chain, reload }: { poll: PollView; chain: ChainState; reload(): Promise<void> }) {
  const { wallet } = useWallet();
  const { busy, error, run } = useAction();
  const [note, setNote] = useState<string | null>(null);
  const authority = new PublicKey(poll.authority!);
  const isAuthority = wallet?.publicKey.equals(authority) ?? false;
  const manual = chain.poll.manualClose;

  const act = (fn: () => Promise<unknown>, msg: string) => run(async () => {
    await fn();
    setNote(msg);
    await reload();
  });

  return (
    <div className="stack">
      <WalletBox />
      <div className="card stack">
        <h2>Prowadzenie głosowania</h2>
        <div className="small">
          <span className="muted">Konto głosowania:</span> <code>{poll.pollPda}</code><br />
          <span className="muted">Pozostały depozyt:</span> {sol(chain.depositLeft)}
        </div>
        {wallet && !isAuthority && (chain.phase === "voting" || chain.phase === "reveal") && manual && (
          <div className="alert warn small">
            Kończyć fazy może tylko portfel, którym założono głosowanie: <code>{authority.toBase58()}</code>
          </div>
        )}
        <div className="row">
          {manual && chain.phase === "voting" && (
            <button className="primary" disabled={busy || !isAuthority}
              onClick={() => act(() => endPhase(wallet!, poll.pollPda!, "voting"), "Głosowanie zakończone — zaczęło się ujawnianie.")}>
              <Busy busy={busy}>Zakończ głosowanie teraz</Busy></button>
          )}
          {manual && chain.phase === "reveal" && (
            <button className="primary" disabled={busy || !isAuthority}
              onClick={() => act(() => endPhase(wallet!, poll.pollPda!, "reveal"), "Ujawnianie zakończone — można finalizować.")}>
              <Busy busy={busy}>Zakończ ujawnianie teraz</Busy></button>
          )}
          {chain.phase === "ended" && (
            <button className="primary" disabled={busy || !wallet}
              onClick={() => act(async () => {
                const before = chain.depositLeft;
                await finalizeOnChain(wallet!, poll.pollPda!, authority);
                return before;
              }, "Głosowanie sfinalizowane — wynik jest ostateczny, a rent i reszta depozytu wróciły do organizatora.")}>
              <Busy busy={busy}>Finalizuj</Busy></button>
          )}
        </div>
        {!manual && (chain.phase === "voting" || chain.phase === "reveal") && (
          <p className="muted small">Fazy kończą się same w terminach (głosowanie bez ręcznego zamykania).</p>
        )}
        {chain.phase === "ended" && (
          <p className="muted small">Finalizację może wysłać dowolny portfel — pieniądze i tak trafią do organizatora.</p>
        )}
        {note && <div className="alert ok">{note}</div>}
        <ErrorBox error={error} />
      </div>
    </div>
  );
}
