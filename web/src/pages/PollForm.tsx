import { FormEvent, useState } from "react";
import { useNavigate } from "react-router-dom";
import { api, PollView } from "../lib/api";
import { Busy, ErrorBox, useAction } from "../components/ui";

const UNITS = { m: 60, h: 3600, d: 86400 } as const;
type Unit = keyof typeof UNITS;

function split(secs: number): [number, Unit] {
  if (secs % 86400 === 0) return [secs / 86400, "d"];
  if (secs % 3600 === 0) return [secs / 3600, "h"];
  return [Math.round(secs / 60), "m"];
}

function Duration({ label, hint, value, onChange }: {
  label: string; hint: string; value: number; onChange(v: number): void;
}) {
  const [n, u] = split(value);
  return (
    <label>{label}
      <span className="hint">{hint}</span>
      <div className="row">
        <input type="number" min={1} style={{ width: "7rem" }} value={n}
          onChange={(e) => onChange(Math.max(1, Number(e.target.value)) * UNITS[u])} />
        <select value={u} onChange={(e) => onChange(n * UNITS[e.target.value as Unit])}>
          <option value="m">minut</option>
          <option value="h">godzin</option>
          <option value="d">dni</option>
        </select>
      </div>
    </label>
  );
}

export interface PollInput {
  title: string;
  question: string;
  description: string;
  votingSecs: number;
  revealSecs: number;
  manualClose: boolean;
}

export function PollForm({ initial, submitLabel, onSubmit }: {
  initial: PollInput;
  submitLabel: string;
  onSubmit(v: PollInput): Promise<void>;
}) {
  const [v, setV] = useState(initial);
  const { busy, error, setError, run } = useAction();
  const set = <K extends keyof PollInput>(k: K, val: PollInput[K]) => setV({ ...v, [k]: val });

  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (!v.manualClose && v.revealSecs < 3600) {
      return setError("Bez ręcznego zamykania okno ujawniania musi trwać co najmniej 1 godzinę.");
    }
    run(() => onSubmit(v));
  };

  return (
    <form className="card stack" onSubmit={submit}>
      <label>Tytuł<input value={v.title} maxLength={120} onChange={(e) => set("title", e.target.value)} /></label>
      <label>Pytanie
        <span className="hint">Odpowiedź: ZA albo PRZECIW (tyle obsługuje obwód ZK)</span>
        <input value={v.question} maxLength={300} onChange={(e) => set("question", e.target.value)} />
      </label>
      <label>Opis (opcjonalnie)
        <textarea value={v.description} maxLength={2000} onChange={(e) => set("description", e.target.value)} />
      </label>
      <div className="grid2">
        <Duration label="Czas głosowania" hint="Liczony od otwarcia na łańcuchu"
          value={v.votingSecs} onChange={(x) => set("votingSecs", x)} />
        <Duration label="Czas ujawniania" hint="Po głosowaniu; min. 1 h bez ręcznego zamykania"
          value={v.revealSecs} onChange={(x) => set("revealSecs", x)} />
      </div>
      <label className="check">
        <input type="checkbox" checked={v.manualClose} onChange={(e) => set("manualClose", e.target.checked)} />
        <span>
          Ręczne zamykanie faz
          <span className="hint" style={{ display: "block" }}>
            Organizator może wcześniej zakończyć głosowanie i ujawnianie (np. na prezentacji).
            Flaga jest zapisana na łańcuchu — każdy wyborca ją widzi. Bez niej terminy są nienaruszalne.
          </span>
        </span>
      </label>
      <ErrorBox error={error} />
      <div><button className="primary" disabled={busy}><Busy busy={busy}>{submitLabel}</Busy></button></div>
    </form>
  );
}

export function NewPollPage() {
  const nav = useNavigate();
  return (
    <div className="container stack">
      <h1>Nowe głosowanie</h1>
      <p className="muted">
        Najpierw przygotujesz głosowanie i zaprosisz uczestników. Na łańcuch trafi dopiero po
        zamknięciu listy — wtedy zaczyna biec czas głosowania.
      </p>
      <PollForm
        initial={{ title: "", question: "", description: "", votingSecs: 3600, revealSecs: 3600, manualClose: true }}
        submitLabel="Utwórz szkic"
        onSubmit={async (v) => {
          const p = await api.post<PollView>("/api/polls", v);
          nav(`/polls/${p.id}`);
        }}
      />
    </div>
  );
}
