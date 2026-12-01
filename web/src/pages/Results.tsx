import { useCallback, useEffect, useState } from "react";
import { useParams } from "react-router-dom";
import { api, PublicPoll } from "../lib/api";
import { ChainState, fetchChainState } from "../lib/chain";
import { RPC_URL } from "../lib/config";
import { Deadline, ErrorBox, PhaseTimeline, Results, messageOf, useTicker } from "../components/ui";

/** Publiczna strona wynikow — bez logowania. Wynik czytany prosto z lancucha. */
export function ResultsPage() {
  const { id } = useParams<{ id: string }>();
  const [poll, setPoll] = useState<PublicPoll | null>(null);
  const [chain, setChain] = useState<ChainState | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const p = await api.get<PublicPoll>(`/api/public/polls/${id}`);
      setPoll(p);
      if (p.pollPda) setChain(await fetchChainState(p.pollPda));
    } catch (e) {
      setError(messageOf(e));
    }
  }, [id]);

  useEffect(() => {
    load();
    const t = setInterval(load, 5000);
    return () => clearInterval(t);
  }, [load]);

  const now = useTicker(chain?.now);
  if (error && !poll) return <div className="container"><ErrorBox error={error} /></div>;
  if (!poll) return <div className="container muted">Wczytywanie…</div>;

  const explorer = poll.pollPda &&
    `https://explorer.solana.com/address/${poll.pollPda}?cluster=custom&customUrl=${encodeURIComponent(RPC_URL)}`;

  return (
    <div className="container stack">
      <div>
        <h1>{poll.title}</h1>
        <p style={{ fontSize: "1.1rem" }}><strong>{poll.question}</strong></p>
        <p className="muted small">Organizator: {poll.organizer} · uprawnionych: {poll.registered}</p>
      </div>
      <PhaseTimeline phase={poll.status === "open" ? (chain?.phase ?? "voting") : poll.status} />
      {!poll.pollPda && <div className="alert info">Głosowanie nie zostało jeszcze otwarte.</div>}
      {chain && now !== undefined && (
        <div className="card grid2">
          <Deadline label="Koniec głosowania" ts={chain.poll.votingEndsAt.toNumber()} now={now} />
          <Deadline label="Koniec ujawniania" ts={chain.poll.revealEndsAt.toNumber()} now={now} />
          <div><div className="muted small">Oddane głosy</div><strong>{chain.poll.totalVotes.toString()}</strong></div>
          <div><div className="muted small">Ręczne zamykanie</div><strong>{chain.poll.manualClose ? "tak" : "nie"}</strong></div>
        </div>
      )}
      {chain && (chain.phase === "voting"
        ? <div className="card muted">Wynik pojawi się po zakończeniu głosowania — do tego czasu na łańcuchu są tylko zaszyfrowane commitmenty.</div>
        : <div className="card"><h2>Wynik</h2>
            <Results yes={chain.poll.votesYes.toNumber()} no={chain.poll.votesNo.toNumber()}
              total={chain.poll.totalVotes.toNumber()} final={chain.phase === "finalized"} /></div>)}
      {explorer && <p className="small">Konto na łańcuchu: <a href={explorer} target="_blank" rel="noreferrer"><code>{poll.pollPda}</code></a></p>}
      <p className="muted small">
        Treść pytania jest przechowywana w aplikacji; na łańcuchu są: lista uprawnionych (root), terminy i wynik.
      </p>
    </div>
  );
}
