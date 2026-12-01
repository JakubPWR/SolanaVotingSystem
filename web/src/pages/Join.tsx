import { useEffect, useState } from "react";
import { useNavigate, useParams } from "react-router-dom";
import { api } from "../lib/api";
import { Busy, ErrorBox, messageOf, useAction } from "../components/ui";

interface Invite {
  pollId: string;
  title: string;
  status: string;
  organizer: string;
}

export function JoinPage() {
  const { code } = useParams<{ code: string }>();
  const nav = useNavigate();
  const [invite, setInvite] = useState<Invite | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const { busy, error, run } = useAction();

  useEffect(() => {
    api.get<Invite>(`/api/invites/${code}`).then(setInvite).catch((e) => setLoadError(messageOf(e)));
  }, [code]);

  if (loadError) return <div className="container narrow"><ErrorBox error={loadError} /></div>;
  if (!invite) return <div className="container muted">Wczytywanie…</div>;

  return (
    <div className="container narrow">
      <div className="card stack">
        <h1>Zaproszenie</h1>
        <p><strong>{invite.organizer}</strong> zaprasza Cię do głosowania:</p>
        <p style={{ fontSize: "1.1rem" }}><strong>{invite.title}</strong></p>
        {invite.status !== "draft" ? (
          <div className="alert warn">Lista uczestników jest już zamknięta — nie można dołączyć.</div>
        ) : (
          <>
            <p className="muted small">Po dołączeniu wygenerujesz w przeglądarce swój klucz do tego głosowania.</p>
            <ErrorBox error={error} />
            <button className="primary" disabled={busy} onClick={() => run(async () => {
              const r = await api.post<{ pollId: string }>(`/api/invites/${code}/join`);
              nav(`/polls/${r.pollId}`);
            })}><Busy busy={busy}>Dołącz</Busy></button>
          </>
        )}
      </div>
    </div>
  );
}
