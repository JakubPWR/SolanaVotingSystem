/**
 * api.ts — klient API aplikacji (server/). Sesja w ciasteczku httpOnly,
 * naglowek X-ZKVote chroni przed CSRF.
 *
 * UWAGA: tym klientem NIE wysylamy glosow — glosy ida do relayera (relayer-client),
 * bez ciasteczek, zeby serwer kont nie wiedzial, kto zaglosowal.
 */

export class ApiError extends Error {
  constructor(public status: number, message: string, public body?: any) {
    super(message);
  }
}

async function request<T>(method: string, url: string, body?: unknown): Promise<T> {
  const res = await fetch(url, {
    method,
    credentials: "same-origin",
    headers: {
      ...(body !== undefined ? { "Content-Type": "application/json" } : {}),
      ...(method !== "GET" ? { "X-ZKVote": "1" } : {}),
    },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new ApiError(res.status, data.error ?? `Blad ${res.status}`, data);
  return data as T;
}

export const api = {
  get: <T>(url: string) => request<T>("GET", url),
  post: <T>(url: string, body: unknown = {}) => request<T>("POST", url, body),
  put: <T>(url: string, body: unknown) => request<T>("PUT", url, body),
  patch: <T>(url: string, body: unknown) => request<T>("PATCH", url, body),
  del: <T>(url: string) => request<T>("DELETE", url),
};

// ---------------- typy odpowiedzi ----------------

export interface User {
  id: number;
  username: string;
}

export type PollStatus = "draft" | "frozen" | "open";

export interface PollView {
  id: string;
  title: string;
  question: string;
  description: string;
  votingSecs: number;
  revealSecs: number;
  manualClose: boolean;
  status: PollStatus;
  pollPda: string | null;
  authority: string | null;
  organizer: string;
  role: "organizer" | "participant";
  participants: number;
  registered: number;
  me: { participant: boolean; registered: boolean };
  inviteCode?: string;
  participantsList?: { userId: number; username: string; registered: boolean }[];
}

export interface PollSummary {
  id: string;
  title: string;
  status: PollStatus;
  role: "organizer" | "participant";
  pollPda: string | null;
  myRegistered: boolean;
  participants: number;
  registered: number;
}

export interface PublicPoll {
  id: string;
  title: string;
  question: string;
  description: string;
  status: PollStatus;
  pollPda: string | null;
  organizer: string;
  participants: number;
  registered: number;
}
