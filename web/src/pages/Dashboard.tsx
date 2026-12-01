import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api, PollSummary } from "../lib/api";
import { useAuth } from "../lib/auth";
import { ErrorBox, messageOf } from "../components/ui";
import { relativeTime } from "@shared/poll-phase";

const STATUS: Record<string, [string, string]> = {
  draft: ["przygotowanie", ""],
  frozen: ["lista zamknięta", "warn"],
  open: ["na łańcuchu", "accent"],
};

function PollCard({ p }: { p: PollSummary }) {
  const [label, cls] = STATUS[p.status];
  return (
    <Link to={`/polls/${p.id}`} className="card link stack" style={{ gap: "0.4rem" }}>
      <div className="row">
        <strong style={{ flex: 1 }}>{p.title}</strong>
        <span className={`badge ${cls}`}>{label}</span>
      </div>
      <div className="muted small">
        {p.role === "organizer"
          ? `Uczestnicy: ${p.participants}, z kluczem: ${p.registered}`
          : p.myRegistered ? "Twój klucz jest zarejestrowany" : "Musisz zarejestrować klucz"}
      </div>
    </Link>
  );
}

export function DashboardPage() {
  const { vault } = useAuth();
  const [polls, setPolls] = useState<PollSummary[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api.get<PollSummary[]>("/api/polls").then(setPolls).catch((e) => setError(messageOf(e)));
  }, []);

  const mine = polls?.filter((p) => p.role === "organizer") ?? [];
  const joined = polls?.filter((p) => p.role === "participant") ?? [];
  const now = Math.floor(Date.now() / 1000);

  // Przypomnienia z sejfu: oddane, ale nieujawnione glosy
  const pending = Object.entries(vault?.polls ?? {})
    .filter(([, s]) => s.receipt?.castSignature && !s.receipt.revealSignature)
    .map(([id, s]) => ({ id, title: polls?.find((p) => p.id === id)?.title ?? "Głosowanie", ends: s.receipt!.revealEndsAt }));

  return (
    <div className="container stack">
      <div className="row">
        <h1 style={{ flex: 1 }}>Pulpit</h1>
        <Link to="/polls/new" className="button primary">+ Nowe głosowanie</Link>
      </div>
      <ErrorBox error={error} />

      {pending.length > 0 && (
        <div className="alert warn stack" style={{ gap: "0.3rem" }}>
          <strong>Masz nieujawnione głosy</strong>
          {pending.map((r) => (
            <div key={r.id}>
              <Link to={`/polls/${r.id}`}>{r.title}</Link>{" "}
              — {r.ends > now ? `termin ujawnienia ${relativeTime(r.ends, now)}` : "termin minął"}
            </div>
          ))}
          <span className="small">Ujawnienie jest możliwe dopiero po zakończeniu głosowania. Bez niego głos się nie liczy.</span>
        </div>
      )}

      <section className="stack">
        <h2>Biorę udział</h2>
        {polls && joined.length === 0 && (
          <p className="muted">Nie masz zaproszeń. Organizator może Cię dodać po nazwie użytkownika albo wysłać link.</p>
        )}
        <div className="grid2">{joined.map((p) => <PollCard key={p.id} p={p} />)}</div>
      </section>

      <section className="stack">
        <h2>Organizuję</h2>
        {polls && mine.length === 0 && <p className="muted">Nie utworzyłeś(-aś) jeszcze żadnego głosowania.</p>}
        <div className="grid2">{mine.map((p) => <PollCard key={p.id} p={p} />)}</div>
      </section>
    </div>
  );
}
