// Checks of the request wrapper: what is sent, and how an answer becomes a value or an error.
// The browser pieces it relies on (fetch, localStorage) are replaced by recording stand-ins.
import assert from "node:assert/strict";
import { beforeEach, test } from "node:test";

const stored = new Map<string, string>();
globalThis.localStorage = {
  getItem: (key: string) => stored.get(key) ?? null,
  setItem: (key: string, value: string) => void stored.set(key, value),
  removeItem: (key: string) => void stored.delete(key),
} as Storage;

interface Sent {
  url: string;
  method: string;
  headers: Headers;
  body: unknown;
}
let sent: Sent[] = [];
let answer: () => Response | Promise<Response> = () => Response.json({});
globalThis.fetch = (async (url: string, init: RequestInit = {}) => {
  sent.push({ url, method: init.method ?? "GET", headers: new Headers(init.headers), body: init.body });
  return answer();
}) as typeof fetch;

const { api, ApiError, query, setUnauthorizedHandler, tokenStore } = await import("../src/lib/api.ts");

let signedOut = 0;
setUnauthorizedHandler(() => {
  signedOut += 1;
});

beforeEach(() => {
  stored.clear();
  sent = [];
  signedOut = 0;
  answer = () => Response.json({});
});

async function failure(work: Promise<unknown>): Promise<InstanceType<typeof ApiError>> {
  try {
    await work;
  } catch (error) {
    assert.ok(error instanceof ApiError);
    return error;
  }
  throw new Error("the request was expected to fail");
}

test("query strings leave out empty filters and encode the rest", () => {
  assert.equal(query({}), "");
  assert.equal(query({ status: "", host_id: null, severity: undefined }), "");
  assert.equal(query({ limit: 50, offset: 0, q: "ağ & port" }), "?limit=50&offset=0&q=a%C4%9F+%26+port");
});

test("the session token is sent once it is stored and not before", async () => {
  await api.get("/hosts");
  assert.equal(sent[0].url, "/api/hosts");
  assert.equal(sent[0].headers.get("Authorization"), null);

  tokenStore.set("oturum-anahtari");
  await api.get("/hosts");
  assert.equal(sent[1].headers.get("Authorization"), "Bearer oturum-anahtari");

  tokenStore.clear();
  await api.get("/hosts");
  assert.equal(sent[2].headers.get("Authorization"), null);
});

test("bodies are sent as JSON and requests without one carry no content type", async () => {
  await api.post("/mutes", { rule_prefix: "perf.", hours: 2 });
  assert.equal(sent[0].method, "POST");
  assert.equal(sent[0].headers.get("Content-Type"), "application/json");
  assert.deepEqual(JSON.parse(String(sent[0].body)), { rule_prefix: "perf.", hours: 2 });

  await api.post("/alerts/7/acknowledge");
  assert.equal(sent[1].body, undefined);
  assert.equal(sent[1].headers.get("Content-Type"), null);

  await api.put("/settings/thresholds", { cpu_percent: 90 });
  await api.patch("/hosts/h1", { display_name: "Muhasebe" });
  assert.deepEqual(sent.slice(2).map((request) => request.method), ["PUT", "PATCH"]);
});

test("an answer without content resolves to nothing", async () => {
  answer = () => new Response(null, { status: 204 });
  assert.equal(await api.delete("/users/3"), undefined);
  assert.equal(sent[0].method, "DELETE");
});

test("the server's explanation becomes the error message", async () => {
  answer = () => Response.json({ detail: "Son yönetici hesabı silinemez" }, { status: 400 });
  const error = await failure(api.delete("/users/1"));
  assert.equal(error.status, 400);
  assert.equal(error.message, "Son yönetici hesabı silinemez");
});

test("validation errors and answers without JSON get a general message", async () => {
  answer = () => Response.json({ detail: [{ loc: ["body", "hours"], msg: "..." }] }, { status: 422 });
  assert.equal((await failure(api.post("/mutes", {}))).message, "Gönderilen bilgiler geçersiz");

  answer = () => new Response("<html>Bad Gateway</html>", { status: 502 });
  const error = await failure(api.get("/overview"));
  assert.equal(error.status, 502);
  assert.equal(error.message, "İstek başarısız oldu (502)");
});

test("an expired session signs the user out, a wrong password at sign-in does not", async () => {
  answer = () => Response.json({ detail: "Oturum geçersiz veya süresi dolmuş" }, { status: 401 });
  await failure(api.get("/hosts"));
  assert.equal(signedOut, 1);

  await failure(api.post("/auth/login", { username: "admin", password: "yanlis" }));
  assert.equal(signedOut, 1);

  answer = () => Response.json({ detail: "Bu işlem için yönetici yetkisi gerekli" }, { status: 403 });
  await failure(api.get("/users"));
  assert.equal(signedOut, 1);
});

test("a request that never reaches the server is reported as a connection problem", async () => {
  answer = () => {
    throw new TypeError("fetch failed");
  };
  const error = await failure(api.get("/overview"));
  assert.equal(error.status, 0);
  assert.match(error.message, /Sunucuya ulaşılamıyor/);
  assert.equal(signedOut, 0);
});
