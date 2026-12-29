import assert from "node:assert/strict";
import { test } from "node:test";
import { planText, setZoneName, SHORTCUTS, zoneText } from "../src/lib/governance.ts";
import { applyAppearance, byGroup, chunks, clientName, DEFAULT_APPEARANCE, readAppearance, searchTopics } from "../src/lib/team.ts";
import { GLOSSARY, HOW_TO, SCORES } from "../src/pages/helpContent.ts";

test("a session shows the browser and the system", () => {
  const chrome = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36";
  assert.equal(clientName(chrome), "Chrome · Windows");
  assert.equal(clientName(`${chrome} Edg/130.0`), "Edge · Windows");
  assert.equal(clientName("Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) Version/18.0 Safari/604.1"), "Safari · iPhone");
  assert.equal(clientName("curl/8.7.1"), "curl/8.7.1");
  assert.equal(clientName(""), "Bilinmeyen istemci");
});

test("an unreadable appearance falls back to the default", () => {
  assert.deepEqual(readAppearance(null), DEFAULT_APPEARANCE);
  assert.deepEqual(readAppearance("null"), DEFAULT_APPEARANCE);
  assert.deepEqual(readAppearance('{"size":400,"contrast":"evet"}'), DEFAULT_APPEARANCE);
  assert.deepEqual(readAppearance('{"size":125,"contrast":true,"calm":true}'), { size: 125, contrast: true, calm: true });
});

test("the appearance is written to the document", () => {
  const set: Record<string, unknown> = {};
  const root = {
    style: { setProperty: (key: string, value: string) => void (set[key] = value) },
    toggleAttribute: (key: string, on: boolean) => void (set[key] = on),
  };
  applyAppearance({ size: 110, contrast: true, calm: false }, root as unknown as HTMLElement);
  assert.deepEqual(set, { "--zoom": "1.1", "data-contrast": true, "data-calm": false });
});

test("a large group is sent in pieces the server takes", () => {
  assert.deepEqual(chunks([1, 2, 3, 4, 5], 2), [[1, 2], [3, 4], [5]]);
  assert.deepEqual(chunks([]), []);
});

test("open points come first within their group", () => {
  const rows = [["a", "ok"], ["b", "ok"], ["a", "fail"], ["a", "warn"]].map(([group, state]) => ({ group, state: state as "ok" }));
  assert.deepEqual(byGroup(rows).map(([name, items]) => [name, items.map((item) => item.state)]), [["a", ["fail", "warn", "ok"]], ["b", ["ok"]]]);
});

test("help finds topics by all words, with Turkish letters", () => {
  assert.ok(searchTopics(HOW_TO, "ÇALINDI").length === 1);
  assert.ok(searchTopics(SCORES, "risk puanı").length >= 1);
  assert.equal(searchTopics(GLOSSARY, "webhook uzaylı").length, 0);
  assert.equal(searchTopics(GLOSSARY, "").length, GLOSSARY.length);
});

test("a named zone replaces the distance to UTC", () => {
  const plan = { days: [1], start_minute: 60, duration_minutes: 60, utc_offset: 180 };
  setZoneName("Pacific/Kiritimati");
  assert.equal(zoneText(180), "Pacific/Kiritimati");
  assert.ok(planText(plan, 180).endsWith(" · Pacific/Kiritimati"));
  setZoneName(Intl.DateTimeFormat().resolvedOptions().timeZone);
  assert.ok(!planText(plan, 0).includes("·"));
  setZoneName("");
  assert.equal(zoneText(180), "UTC+3");
});

test("every shortcut has its own letter", () => {
  assert.equal(new Set(SHORTCUTS.map((item) => item.key)).size, SHORTCUTS.length);
});
