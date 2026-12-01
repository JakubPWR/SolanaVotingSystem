/**
 * web-server.test.ts — API aplikacji web (server/): konta, sesje, sejf, uprawnienia,
 * cykl zycia glosowania i weryfikacja otwarcia na lancuchu.
 *
 * Serwer startuje w procesie testu z baza w pamieci. Otwarcie glosowania sprawdzane jest
 * na prawdziwym walidatorze (anchor test), wiec test jest w tests/ i chodzi w `npm test`.
 */

import * as anchor from "@coral-xyz/anchor";
import { Program } from "@coral-xyz/anchor";
import { VotingZk } from "../target/types/voting_zk";
import { assert } from "chai";
import * as http from "http";
import { AddressInfo } from "net";
import { randomBytes } from "crypto";
import { createApp, MAX_PARTICIPANTS } from "../server/app";
import { openDb, Db } from "../server/db";
import { rootOf, solanaVerifier } from "../server/chain";
import { FIELD_R, getPoseidonHasher } from "../scripts/poseidon";
import { hexToBytes32 } from "../scripts/generate-proof";
import { pollAddress } from "../scripts/poll-address";
import { chainNow } from "../scripts/poll-phase";
import { generatePrivKey } from "../scripts/voter";
import { terminateSnarkjs } from "./helpers/vote-fixture";

/** Klient HTTP z wlasnym "sloikiem" ciasteczek — jak osobna przegladarka. */
class Client {
  cookie = "";
  private base: string;
  constructor(base: string) {
    this.base = base;
  }

  async req(method: string, path: string, body?: unknown, opts: { csrf?: boolean } = {}) {
    const res = await fetch(this.base + path, {
      method,
      headers: {
        ...(body !== undefined ? { "Content-Type": "application/json" } : {}),
        ...(opts.csrf === false || method === "GET" ? {} : { "X-ZKVote": "1" }),
        ...(this.cookie ? { Cookie: this.cookie } : {}),
      },
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const set = res.headers.get("set-cookie");
    if (set) this.cookie = set.split(";")[0].endsWith("=") ? "" : set.split(";")[0];
    return { status: res.status, body: (await res.json().catch(() => ({}))) as any, setCookie: set };
  }
  get = (p: string) => this.req("GET", p);
  post = (p: string, b: unknown = {}) => this.req("POST", p, b);
  put = (p: string, b: unknown) => this.req("PUT", p, b);
  patch = (p: string, b: unknown) => this.req("PATCH", p, b);
  del = (p: string) => this.req("DELETE", p);
}

const hex = (n: number) => randomBytes(n).toString("hex");
let uniq = 0;
const name = (p: string) => `${p}_${Date.now().toString(36)}_${uniq++}`;

describe("web: API aplikacji (server/)", () => {
  const provider = anchor.AnchorProvider.env();
  anchor.setProvider(provider);
  const program = anchor.workspace.VotingZk as Program<VotingZk>;

  let db: Db;
  let server: http.Server;
  let base: string;

  /** Nowy uzytkownik z wlasnymi ciasteczkami. */
  async function user(prefix = "u") {
    const c = new Client(base);
    const username = name(prefix);
    const authKey = hex(32);
    const r = await c.post("/api/auth/register", { username, kdfSalt: hex(16), authKey });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    return Object.assign(c, { username, authKey, id: r.body.id as number });
  }

  const pollInput = (over: object = {}) => ({
    title: "Budzet 2027", question: "Czy przyjmujemy budzet?", description: "",
    votingSecs: 3600, revealSecs: 3600, manualClose: true, ...over,
  });

  before(async () => {
    db = openDb(":memory:");
    const app = createApp({
      db, chain: solanaVerifier(provider.connection.rpcEndpoint), secret: hex(32), authAttemptsPerIp: 1000,
    });
    server = http.createServer(app);
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  });

  after(async () => {
    await new Promise<void>((r) => server.close(() => r()));
    await terminateSnarkjs();
  });

  // ----------------------------------------------------------------
  describe("konta i sesje", () => {
    it("rejestracja ustawia ciasteczko httpOnly + SameSite=Strict, /api/me zwraca uzytkownika", async () => {
      const c = new Client(base);
      const username = name("ala");
      const r = await c.post("/api/auth/register", { username, kdfSalt: hex(16), authKey: hex(32) });
      assert.equal(r.status, 200);
      assert.match(r.setCookie!, /HttpOnly/);
      assert.match(r.setCookie!, /SameSite=Strict/);
      assert.equal((await c.get("/api/me")).body.username, username);
    });

    it("odrzuca zajeta nazwe, zla nazwe i brak naglowka CSRF", async () => {
      const u = await user();
      const c = new Client(base);
      assert.equal((await c.post("/api/auth/register", { username: u.username, kdfSalt: hex(16), authKey: hex(32) })).status, 409);
      assert.equal((await c.post("/api/auth/register", { username: "a b", kdfSalt: hex(16), authKey: hex(32) })).status, 400);
      const noCsrf = await c.req("POST", "/api/auth/register", { username: name("x"), kdfSalt: hex(16), authKey: hex(32) }, { csrf: false });
      assert.equal(noCsrf.status, 403);
    });

    it("logowanie: zly klucz 401, dobry 200; wylogowanie konczy sesje", async () => {
      const u = await user();
      const c = new Client(base);
      assert.equal((await c.post("/api/auth/login", { username: u.username, authKey: hex(32) })).status, 401);
      assert.equal((await c.post("/api/auth/login", { username: u.username, authKey: u.authKey })).status, 200);
      assert.equal((await c.get("/api/me")).status, 200);
      const stale = c.cookie;
      await c.post("/api/auth/logout");
      const again = new Client(base);
      again.cookie = stale;
      assert.equal((await again.get("/api/me")).status, 401, "Stary token nie moze dzialac po wylogowaniu");
    });

    it("parametry KDF nie zdradzaja, czy konto istnieje", async () => {
      const u = await user();
      const c = new Client(base);
      const real = await c.post("/api/auth/params", { username: u.username });
      const fake1 = await c.post("/api/auth/params", { username: "nie_ma_takiego" });
      const fake2 = await c.post("/api/auth/params", { username: "nie_ma_takiego" });
      assert.match(real.body.kdfSalt, /^[0-9a-f]{32}$/);
      assert.match(fake1.body.kdfSalt, /^[0-9a-f]{32}$/);
      assert.equal(fake1.body.kdfSalt, fake2.body.kdfSalt, "Falszywa sol musi byc stala");
      assert.equal(real.body.iterations, fake1.body.iterations);
    });

    it("bez sesji nie ma dostepu do glosowan ani sejfu", async () => {
      const c = new Client(base);
      assert.equal((await c.get("/api/polls")).status, 401);
      assert.equal((await c.get("/api/vault")).status, 401);
    });
  });

  // ----------------------------------------------------------------
  describe("sejf (tylko szyfrogram, wersjonowanie)", () => {
    it("zapis z wersja, konflikt 409 przy nieaktualnej wersji", async () => {
      const u = await user();
      assert.deepEqual((await u.get("/api/vault")).body, { ciphertext: null, iv: null, version: 0 });
      const blob = { ciphertext: randomBytes(64).toString("base64"), iv: randomBytes(12).toString("base64") };
      assert.equal((await u.put("/api/vault", { ...blob, expectedVersion: 0 })).body.version, 1);
      const conflict = await u.put("/api/vault", { ...blob, expectedVersion: 0 });
      assert.equal(conflict.status, 409);
      assert.equal(conflict.body.version, 1);
      assert.equal((await u.get("/api/vault")).body.ciphertext, blob.ciphertext);
    });

    it("sejf jednego uzytkownika nie jest widoczny dla innego", async () => {
      const a = await user(), b = await user();
      const blob = { ciphertext: randomBytes(32).toString("base64"), iv: randomBytes(12).toString("base64") };
      await a.put("/api/vault", { ...blob, expectedVersion: 0 });
      assert.isNull((await b.get("/api/vault")).body.ciphertext);
    });
  });

  // ----------------------------------------------------------------
  describe("glosowanie: przygotowanie i uprawnienia", () => {
    it("walidacja: bez manual_close okno ujawniania >= 1h", async () => {
      const org = await user("org");
      assert.equal((await org.post("/api/polls", pollInput({ manualClose: false, revealSecs: 600 }))).status, 400);
      assert.equal((await org.post("/api/polls", pollInput({ manualClose: true, revealSecs: 600 }))).status, 200);
    });

    it("uczestnicy: dodanie po nazwie, link zaproszenia, obcy nie widzi glosowania", async () => {
      const org = await user("org"), ala = await user("ala"), bob = await user("bob"), eve = await user("eve");
      const p = (await org.post("/api/polls", pollInput())).body;

      assert.equal((await eve.get(`/api/polls/${p.id}`)).status, 403);
      assert.equal((await org.post(`/api/polls/${p.id}/participants`, { username: "nie_ma" })).status, 404);
      assert.equal((await org.post(`/api/polls/${p.id}/participants`, { username: ala.username })).status, 200);
      assert.equal((await bob.post(`/api/invites/${p.inviteCode}/join`)).status, 200);

      const view = (await org.get(`/api/polls/${p.id}`)).body;
      assert.equal(view.participants, 2);
      assert.sameMembers(view.participantsList.map((x: any) => x.username), [ala.username, bob.username]);

      // uczestnik widzi glosowanie, ale nie liste osob ani kodu zaproszenia; nie moze nic zmieniac
      const asAla = (await ala.get(`/api/polls/${p.id}`)).body;
      assert.equal(asAla.role, "participant");
      assert.notProperty(asAla, "participantsList");
      assert.notProperty(asAla, "inviteCode");
      assert.equal((await ala.post(`/api/polls/${p.id}/participants`, { username: eve.username })).status, 403);
      assert.equal((await ala.patch(`/api/polls/${p.id}`, pollInput({ title: "Hack" }))).status, 403);
      assert.equal((await ala.post(`/api/polls/${p.id}/freeze`)).status, 403);
    });

    it(`limit ${MAX_PARTICIPANTS} uczestnikow (drzewo glebokosci 6)`, async function () {
      this.timeout(120_000);
      const org = await user("org");
      const p = (await org.post("/api/polls", pollInput())).body;
      for (let i = 0; i < MAX_PARTICIPANTS; i++) {
        const u = await user("v");
        assert.equal((await u.post(`/api/invites/${p.inviteCode}/join`)).status, 200);
      }
      const extra = await user("v");
      const r = await extra.post(`/api/invites/${p.inviteCode}/join`);
      assert.equal(r.status, 409);
      assert.include(r.body.error, String(MAX_PARTICIPANTS));
    });

    it("lisc: tylko element pola, tylko raz, bez duplikatow; serwer nie dostaje klucza", async () => {
      const org = await user("org"), ala = await user("ala"), bob = await user("bob");
      const p = (await org.post("/api/polls", pollInput())).body;
      await ala.post(`/api/invites/${p.inviteCode}/join`);
      await bob.post(`/api/invites/${p.inviteCode}/join`);

      const hash = await getPoseidonHasher();
      const privKey = generatePrivKey();
      const leaf = hash([privKey]).toString();

      assert.equal((await ala.post(`/api/polls/${p.id}/leaf`, { leaf: FIELD_R.toString() })).status, 400);
      assert.equal((await ala.post(`/api/polls/${p.id}/leaf`, { leaf: "abc" })).status, 400);
      assert.equal((await ala.post(`/api/polls/${p.id}/leaf`, { leaf })).status, 200);
      assert.equal((await ala.post(`/api/polls/${p.id}/leaf`, { leaf })).status, 409, "drugi raz");
      assert.equal((await bob.post(`/api/polls/${p.id}/leaf`, { leaf })).status, 409, "cudzy lisc");
      assert.equal((await org.post(`/api/polls/${p.id}/leaf`, { leaf: "123" })).status, 403, "organizator nie jest uczestnikiem");

      // W calej bazie nie ma klucza prywatnego — tylko lisc
      const dump = JSON.stringify(["users", "sessions", "vaults", "polls", "participants"]
        .map((t) => db.prepare(`SELECT * FROM ${t}`).all()), (_k, v) => (typeof v === "bigint" ? String(v) : v));
      assert.notInclude(dump, privKey.toString());
      assert.include(dump, leaf);
    });

    it("zamrozenie listy: blokuje zmiany; liscie widza tylko uczestnicy", async () => {
      const org = await user("org"), ala = await user("ala"), bob = await user("bob"), eve = await user("eve");
      const p = (await org.post("/api/polls", pollInput())).body;
      await ala.post(`/api/invites/${p.inviteCode}/join`);
      await bob.post(`/api/invites/${p.inviteCode}/join`);

      assert.equal((await org.post(`/api/polls/${p.id}/freeze`)).status, 409, "nikt nie ma klucza");
      assert.equal((await ala.get(`/api/polls/${p.id}/leaves`)).status, 409, "lista jeszcze otwarta");
      await ala.post(`/api/polls/${p.id}/leaf`, { leaf: "12345" });
      assert.equal((await org.post(`/api/polls/${p.id}/freeze`)).status, 200);

      assert.equal((await bob.post(`/api/polls/${p.id}/leaf`, { leaf: "999" })).status, 409, "po zamrozeniu");
      assert.equal((await org.post(`/api/polls/${p.id}/participants`, { username: eve.username })).status, 409);
      assert.equal((await eve.post(`/api/invites/${p.inviteCode}/join`)).status, 409);
      assert.equal((await org.patch(`/api/polls/${p.id}`, pollInput())).status, 409);

      assert.deepEqual((await ala.get(`/api/polls/${p.id}/leaves`)).body.leaves, ["12345"]);
      assert.equal((await eve.get(`/api/polls/${p.id}/leaves`)).status, 403);

      assert.equal((await org.post(`/api/polls/${p.id}/unfreeze`)).status, 200);
      assert.equal((await bob.post(`/api/polls/${p.id}/leaf`, { leaf: "999" })).status, 200, "po odmrozeniu znow mozna");
    });
  });

  // ----------------------------------------------------------------
  describe("otwarcie: weryfikacja konta Poll na lancuchu", () => {
    let org: Awaited<ReturnType<typeof user>>;
    let pollId: string;
    let leaves: bigint[];

    async function initOnChain(root: bigint) {
      const chainPollId = BigInt(Date.now()) + BigInt(uniq++);
      const pda = pollAddress(program.programId, provider.wallet.publicKey, chainPollId);
      const now = await chainNow(provider.connection);
      await program.methods
        .initializePoll(new anchor.BN(chainPollId.toString()), Array.from(hexToBytes32(root)), new anchor.BN(0),
          new anchor.BN(now + 3600), new anchor.BN(now + 7200), true)
        .accounts({ authority: provider.wallet.publicKey, poll: pda } as any)
        .rpc();
      return pda.toBase58();
    }

    before(async () => {
      org = await user("org");
      const ala = await user("ala"), bob = await user("bob");
      const p = (await org.post("/api/polls", pollInput())).body;
      pollId = p.id;
      const hash = await getPoseidonHasher();
      for (const u of [ala, bob]) {
        await u.post(`/api/invites/${p.inviteCode}/join`);
        await u.post(`/api/polls/${p.id}/leaf`, { leaf: hash([generatePrivKey()]).toString() });
      }
      await org.post(`/api/polls/${p.id}/freeze`);
      leaves = (await ala.get(`/api/polls/${p.id}/leaves`)).body.leaves.map(BigInt);
    });

    it("odrzuca nieistniejace konto", async () => {
      const r = await org.post(`/api/polls/${pollId}/open`, { pollPda: anchor.web3.Keypair.generate().publicKey.toBase58() });
      assert.equal(r.status, 409);
      assert.include(r.body.error, "nie ma takiego");
    });

    it("odrzuca konto z innym rootem niz zamrozona lista (inni wyborcy)", async () => {
      const wrong = await initOnChain(await rootOf([...leaves, BigInt(42)]));
      const r = await org.post(`/api/polls/${pollId}/open`, { pollPda: wrong });
      assert.equal(r.status, 409);
      assert.include(r.body.error, "Root");
      assert.equal((await org.get(`/api/polls/${pollId}`)).body.status, "frozen");
    });

    it("przyjmuje konto z wlasciwym rootem i zapisuje portfel organizatora", async () => {
      const pda = await initOnChain(await rootOf(leaves));
      const r = await org.post(`/api/polls/${pollId}/open`, { pollPda: pda });
      assert.equal(r.status, 200, JSON.stringify(r.body));
      assert.equal(r.body.status, "open");
      assert.equal(r.body.pollPda, pda);
      assert.equal(r.body.authority, provider.wallet.publicKey.toBase58());

      // po otwarciu: lista publiczna, nic nie da sie zmienic
      assert.equal((await new Client(base).get(`/api/polls/${pollId}/leaves`)).status, 200);
      assert.equal((await org.post(`/api/polls/${pollId}/unfreeze`)).status, 409);
      assert.equal((await org.del(`/api/polls/${pollId}`)).status, 409);
    });

    it("tego samego konta nie da sie przypisac do innego glosowania", async () => {
      const other = (await org.post("/api/polls", pollInput())).body;
      const pda = (await org.get(`/api/polls/${pollId}`)).body.pollPda;
      const ala = await user("ala");
      await ala.post(`/api/invites/${other.inviteCode}/join`);
      await ala.post(`/api/polls/${other.id}/leaf`, { leaf: "777" });
      await org.post(`/api/polls/${other.id}/freeze`);
      assert.equal((await org.post(`/api/polls/${other.id}/open`, { pollPda: pda })).status, 409);
    });

    it("publiczny widok nie ujawnia uczestnikow ani kodu zaproszenia", async () => {
      const r = await new Client(base).get(`/api/public/polls/${pollId}`);
      assert.equal(r.status, 200);
      assert.equal(r.body.registered, 2);
      assert.notProperty(r.body, "participantsList");
      assert.notProperty(r.body, "inviteCode");
    });
  });
});
