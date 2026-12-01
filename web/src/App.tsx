import { ReactNode } from "react";
import { BrowserRouter, Navigate, NavLink, Route, Routes, useLocation } from "react-router-dom";
import { AuthProvider, useAuth } from "./lib/auth";
import { useWallet, WalletProvider } from "./lib/wallet";
import { LoginPage, RegisterPage } from "./pages/Auth";
import { DashboardPage } from "./pages/Dashboard";
import { NewPollPage } from "./pages/PollForm";
import { PollPage } from "./pages/PollPage";
import { JoinPage } from "./pages/Join";
import { ResultsPage } from "./pages/Results";

function TopBar() {
  const { user, logout } = useAuth();
  const wallet = useWallet();
  // Wylogowanie odlacza tez portfel — kolejna osoba w tej przegladarce nie dostanie
  // podlaczonego portfela organizatora
  const signOut = async () => {
    wallet.disconnect();
    await logout();
  };
  return (
    <header className="topbar">
      <NavLink to="/" className="brand">ZK Głosowanie</NavLink>
      {user && (
        <nav>
          <NavLink to="/" end>Pulpit</NavLink>
          <NavLink to="/polls/new">Nowe głosowanie</NavLink>
        </nav>
      )}
      <span className="spacer" />
      {user && (
        <>
          <span className="muted small">{user.username}</span>
          <button onClick={signOut}>Wyloguj</button>
        </>
      )}
    </header>
  );
}

function RequireAuth({ children }: { children: ReactNode }) {
  const { user } = useAuth();
  const loc = useLocation();
  if (user === undefined) return <div className="container muted">Wczytywanie…</div>;
  if (!user) return <Navigate to={`/login?next=${encodeURIComponent(loc.pathname + loc.search)}`} replace />;
  return <>{children}</>;
}

export function App() {
  return (
    <BrowserRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
      <AuthProvider>
        <WalletProvider>
          <TopBar />
          <main>
            <Routes>
              <Route path="/login" element={<LoginPage />} />
              <Route path="/register" element={<RegisterPage />} />
              <Route path="/results/:id" element={<ResultsPage />} />
              <Route path="/" element={<RequireAuth><DashboardPage /></RequireAuth>} />
              <Route path="/polls/new" element={<RequireAuth><NewPollPage /></RequireAuth>} />
              <Route path="/polls/:id" element={<RequireAuth><PollPage /></RequireAuth>} />
              <Route path="/join/:code" element={<RequireAuth><JoinPage /></RequireAuth>} />
              <Route path="*" element={<Navigate to="/" replace />} />
            </Routes>
          </main>
        </WalletProvider>
      </AuthProvider>
    </BrowserRouter>
  );
}
