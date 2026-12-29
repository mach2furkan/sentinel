// Checks of the helpers behind the event context, saved searches and the computer report.
import assert from "node:assert/strict";
import { test } from "node:test";

const inspect = await import("../src/lib/inspect.ts");

const search = (name: string, extra: Partial<Record<string, unknown>> = {}) => ({
  name,
  host: "",
  category: "",
  severity: "",
  hours: 24,
  text: "",
  kind: "",
  user: "",
  address: "",
  ...extra,
});

test("the context window is centred on the event", () => {
  const window = inspect.contextWindow("2026-12-20T10:00:00.000Z", 5);
  assert.deepEqual(window, { since: "2026-12-20T09:55:00.000Z", until: "2026-12-20T10:05:00.000Z" });
  assert.equal(inspect.contextWindow("bozuk tarih", 5), null);
  assert.equal(inspect.contextWindow("", 5), null);
});

test("offsets are written in seconds and minutes with a sign", () => {
  assert.equal(inspect.formatOffset(-133_000), "−2 dk 13 sn");
  assert.equal(inspect.formatOffset(45_000), "+45 sn");
  assert.equal(inspect.formatOffset(0), "aynı an");
  assert.equal(inspect.formatOffset(120_000), "+2 dk");
  assert.equal(inspect.formatOffset(400), "aynı an", "under half a second is the same moment");
});

test("an alert overlaps the window when it was open inside it", () => {
  const since = "2026-12-20T10:00:00.000Z";
  const until = "2026-12-20T10:10:00.000Z";
  const now = Date.parse("2026-12-20T12:00:00.000Z");
  // Still open: it runs until now, so it overlaps.
  assert.equal(inspect.overlapsWindow("2026-12-20T09:00:00.000Z", null, since, until, now), true);
  // Opened after the window ended.
  assert.equal(inspect.overlapsWindow("2026-12-20T10:20:00.000Z", null, since, until, now), false);
  // Resolved before the window started.
  assert.equal(inspect.overlapsWindow("2026-12-20T08:00:00.000Z", "2026-12-20T09:30:00.000Z", since, until, now), false);
  // Resolved inside the window.
  assert.equal(inspect.overlapsWindow("2026-12-20T09:50:00.000Z", "2026-12-20T10:05:00.000Z", since, until, now), true);
  assert.equal(inspect.overlapsWindow("bozuk", null, since, until, now), false);
});

test("a corrupt saved list reads as empty", () => {
  assert.deepEqual(inspect.parseSaved(null), []);
  assert.deepEqual(inspect.parseSaved("{bozuk"), []);
  assert.deepEqual(inspect.parseSaved('{"name":"tek"}'), []);
  assert.deepEqual(inspect.parseSaved("null"), []);
});

test("saved searches keep only usable entries and fill missing fields", () => {
  const raw = JSON.stringify([
    42,
    null,
    { name: "  " },
    { name: 7 },
    { name: "Yönetici girişleri", kind: "auth_failure", hours: 168, extra: true },
    { name: "Ağ", hours: "çok" },
  ]);
  assert.deepEqual(inspect.parseSaved(raw), [
    search("Yönetici girişleri", { kind: "auth_failure", hours: 168 }),
    search("Ağ"),
  ]);
});

test("at most twenty saved searches are read", () => {
  const raw = JSON.stringify(Array.from({ length: 25 }, (_, index) => ({ name: `Arama ${index}` })));
  const items = inspect.parseSaved(raw);
  assert.equal(items.length, inspect.SAVED_SEARCH_LIMIT);
  assert.equal(items[19].name, "Arama 19");
});

test("saving under an existing name replaces it and moves it to the top", () => {
  const list = [search("Gece"), search("Gündüz"), search("Haftalık")];
  const updated = inspect.upsertSaved(list, search("gündüz", { kind: "usb" }));
  assert.deepEqual(updated.map((item) => item.name), ["gündüz", "Gece", "Haftalık"]);
  assert.equal(updated[0].kind, "usb");
});

test("the list never grows past its limit", () => {
  let list: ReturnType<typeof search>[] = [];
  for (let index = 0; index < 25; index += 1) list = inspect.upsertSaved(list, search(`Arama ${index}`));
  assert.equal(list.length, inspect.SAVED_SEARCH_LIMIT);
  assert.equal(list[0].name, "Arama 24");
});

test("a saved search can be removed by its name", () => {
  const list = [search("Gece"), search("Gündüz")];
  assert.deepEqual(inspect.removeSaved(list, "Gece").map((item) => item.name), ["Gündüz"]);
  assert.equal(inspect.removeSaved(list, "Yok").length, 2);
});

test("a series summary ignores missing readings", () => {
  assert.equal(inspect.summarize([], "cpu"), null);
  assert.equal(inspect.summarize([{ cpu: null }, { cpu: null }], "cpu"), null);
  assert.equal(inspect.summarize([{ cpu: 10 }, { cpu: null }, { cpu: 30 }], "cpu")?.avg, 20);
  assert.deepEqual(inspect.summarize([{ cpu: 10 }, { cpu: null }, { cpu: 30 }], "cpu"), { avg: 20, max: 30, samples: 2 });
  assert.equal(inspect.summarize([{ mem: 5 }], "cpu"), null, "a missing key is no reading");
  assert.equal(inspect.summarize([{ cpu: "12" }], "cpu"), null, "text is not a reading");
});
