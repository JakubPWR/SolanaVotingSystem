import { FormEvent, useState } from "react";
import { Link, useLocation, useNavigate } from "react-router-dom";
import { useAuth } from "../lib/auth";
import { passwordProblem } from "../lib/kdf";
import { Busy, ErrorBox, useAction } from "../components/ui";

function useNext() {
  const loc = useLocation();
  return new URLSearchParams(loc.search).get("next") || "/";
}

export function LoginPage() {
  const { login } = useAuth();
  const nav = useNavigate();
  const next = useNext();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const { busy, error, run } = useAction();

  const submit = (e: FormEvent) => {
    e.preventDefault();
    run(async () => {
      await login(username.trim(), password);
      nav(next, { replace: true });
    });
  };

  return (
    <div className="container narrow">
      <form className="card stack" onSubmit={submit}>
        <h1>Logowanie</h1>
        <label>Nazwa użytkownika
          <input autoFocus autoComplete="username" value={username} onChange={(e) => setUsername(e.target.value)} />
        </label>
        <label>Hasło
          <input type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} />
        </label>
        <ErrorBox error={error} />
        <button className="primary" disabled={busy || !username || !password}>
          <Busy busy={busy}>{busy ? "Wyprowadzam klucze z hasła…" : "Zaloguj"}</Busy>
        </button>
        <p className="muted small">Nie masz konta? <Link to={`/register?next=${encodeURIComponent(next)}`}>Zarejestruj się</Link></p>
      </form>
    </div>
  );
}

export function RegisterPage() {
  const { register } = useAuth();
  const nav = useNavigate();
  const next = useNext();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [password2, setPassword2] = useState("");
  const [understood, setUnderstood] = useState(false);
  const { busy, error, setError, run } = useAction();

  const submit = (e: FormEvent) => {
    e.preventDefault();
    const problem = passwordProblem(password) ?? (password !== password2 ? "Hasła się różnią." : null);
    if (problem) return setError(problem);
    run(async () => {
      await register(username.trim(), password);
      nav(next, { replace: true });
    });
  };

  return (
    <div className="container narrow">
      <form className="card stack" onSubmit={submit}>
        <h1>Rejestracja</h1>
        <label>Nazwa użytkownika
          <span className="hint">3–32 znaki: litery, cyfry, _ . - (po niej organizator Cię doda)</span>
          <input autoFocus autoComplete="username" value={username} onChange={(e) => setUsername(e.target.value)} />
        </label>
        <label>Hasło
          <span className="hint">Co najmniej 10 znaków</span>
          <input type="password" autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} />
        </label>
        <label>Powtórz hasło
          <input type="password" autoComplete="new-password" value={password2} onChange={(e) => setPassword2(e.target.value)} />
        </label>
        <div className="alert warn small">
          Hasło szyfruje Twój sejf z kluczami do głosowań <strong>w przeglądarce</strong> — serwer go nie zna
          i <strong>nie może go odzyskać</strong>. Zapomniane hasło oznacza utratę możliwości oddania
          i ujawnienia głosów.
        </div>
        <label className="check">
          <input type="checkbox" checked={understood} onChange={(e) => setUnderstood(e.target.checked)} />
          Rozumiem, że hasła nie da się odzyskać.
        </label>
        <ErrorBox error={error} />
        <button className="primary" disabled={busy || !username || !password || !understood}>
          <Busy busy={busy}>{busy ? "Tworzę konto…" : "Utwórz konto"}</Busy>
        </button>
        <p className="muted small">Masz konto? <Link to={`/login?next=${encodeURIComponent(next)}`}>Zaloguj się</Link></p>
      </form>
    </div>
  );
}
