// Checks of the helpers behind alert handling, accounts and agent health, and of the session change.
import assert from "node:assert/strict";
import { test } from "node:test";

const stored = new Map<string, string>();
globalThis.localStorage = {
  getItem: (key: string) => stored.get(key) ?? null,
  setItem: (key: string, value: string) => void stored.set(key, value),
  removeItem: (key: string) => void stored.delete(key),
} as Storage;

const respond = await import("../src/lib/respond.ts");
const { api, changePassword, setUnauthorizedHandler, tokenStore } = await import("../src/lib/api.ts");

test("the outcome of a bulk action names what was left out and why", () => {
  assert.equal(respond.bulkMessage({ changed: [1, 2], skipped: [] }), "2 uyarı güncellendi, 0 atlandı.");
  const skipped = [
    { id: 3, reason: "resolved" as const },
    { id: 4, reason: "missing" as const },
    { id: 5, reason: "resolved" as const },
  ];
  assert.equal(
    respond.bulkMessage({ changed: [1], skipped }),
    "1 uyarı güncellendi, 3 atlandı (2 zaten kapatılmış, 1 bulunamadı).",
  );
});

test("the collectors column counts what works and never invents a state", () => {
  const row = { host_id: "h", name: "PC", ts: "", collectors: 6, failing: ["logs", "ozel"], queued_events: 0, dropped_events: 0 };
  assert.deepEqual(respond.collectorCell(row), { text: "4/6", tone: "critical", title: "Çalışmayan: Sistem günlüğü, ozel" });
  assert.equal(respond.collectorCell({ ...row, failing: [] }).tone, "good");
  assert.equal(respond.collectorCell(undefined).text, "Bildirilmedi");
});

test("accounts are found by name or computer in either letter case", () => {
  const account = { name: "ADMIN", admin_on: 1, hosts: [{ host_id: "h", name: "PC-İDARİ", admin: true }] };
  assert.ok(respond.matchesAccount(account, "admin") && respond.matchesAccount(account, " idari "));
  assert.ok(respond.matchesAccount(account, "") && !respond.matchesAccount(account, "ayse"));
});

test("a password change does not sign out requests that were under way", async () => {
  let signedOut = 0;
  setUnauthorizedHandler(() => {
    signedOut += 1;
  });
  let finish: (response: Response) => void = () => {};
  const seen: string[] = [];
  globalThis.fetch = (async (url: string, init: RequestInit = {}) => {
    const token = new Headers(init.headers).get("Authorization");
    seen.push(`${url} ${token}`);
    if (url === "/api/auth/password") return new Promise<Response>((resolve) => (finish = resolve));
    return token === "Bearer yeni" ? Response.json({ ok: true }) : Response.json({ detail: "Oturum sonlandırılmış" }, { status: 401 });
  }) as typeof fetch;

  tokenStore.set("eski");
  const change = changePassword("a", "b");
  // Refused before the answer with the new token has arrived.
  const read = api.get("/hosts");
  const write = api.post("/mutes", {}).catch((error) => error);
  await new Promise((resolve) => setTimeout(resolve, 5));
  finish(Response.json({ status: "ok", token: "yeni" }));
  await change;
  assert.deepEqual(await read, { ok: true });
  assert.equal((await write).status, 401, "a change is not repeated without the user");
  assert.equal(signedOut, 0);
  assert.equal(seen.filter((entry) => entry.startsWith("/api/mutes")).length, 1);

  // A session ended by an administrator still leads to the sign-in page.
  tokenStore.set("sonlandirilmis");
  await assert.rejects(api.get("/hosts"));
  assert.equal(signedOut, 1);
});
