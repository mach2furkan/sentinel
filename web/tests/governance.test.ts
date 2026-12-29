// Checks of the helpers behind automation, response targets and the shortcuts, and of the QR codes.
import assert from "node:assert/strict";
import { test } from "node:test";

const governance = await import("../src/lib/governance.ts");
const { qrMatrix, qrPath } = await import("../src/lib/qr.ts");

test("lengths are written in their two largest units", () => {
  assert.equal(governance.minutesText(15), "15 dk");
  assert.equal(governance.minutesText(90), "1 sa 30 dk");
  assert.equal(governance.minutesText(10080), "7 gün");
  assert.equal(governance.minutesText(0.2), "0 dk");
  assert.equal(governance.minutesText(null), "-");
});

test("clock times survive the way to minutes and back", () => {
  for (const minute of [0, 59, 540, 1439]) assert.equal(governance.clockToMinute(governance.minuteToClock(minute)), minute);
});

test("a plan is described with its days, hours and a foreign zone", () => {
  const plan = { days: [1, 2, 3, 4, 5], start_minute: 1380, duration_minutes: 120, utc_offset: 180 };
  assert.equal(governance.planText(plan, 180), "Hafta içi 23:00-01:00 (ertesi gün)");
  assert.equal(governance.planText({ ...plan, days: [7, 3], start_minute: 60 }, 0), "Çar, Paz 01:00-03:00 · UTC+3");
  assert.equal(governance.planText({ ...plan, start_minute: 1320 }, 180), "Hafta içi 22:00-00:00");
  assert.equal(governance.zoneText(-210), "UTC-3:30");
});

test("shares and changes carry their tone", () => {
  assert.equal(governance.shareTone(null), "info");
  assert.equal(governance.shareTone(0), "critical");
  assert.equal(governance.shareTone(100), "good");
  assert.deepEqual(governance.changeText(-20), { text: "Önceki döneme göre %20 az", tone: "good" });
  assert.equal(governance.changeText(5).tone, "medium");
  assert.equal(governance.changeText(undefined).tone, "info");
});

test("a page opens with g and its letter, in time", () => {
  const wait = governance.shortcutFor("g", null, 1000);
  assert.deepEqual(wait, { type: "wait", since: 1000 });
  assert.deepEqual(governance.shortcutFor("U", 1000, 1500), { type: "go", to: "/alerts" });
  assert.deepEqual(governance.shortcutFor("g", 1000, 1500), { type: "go", to: "/" });
  assert.equal(governance.shortcutFor("u", 1000, 9000), null);
  assert.equal(governance.shortcutFor("u", null, 0), null);
  assert.deepEqual(governance.shortcutFor("?", null, 0), { type: "help" });
  const keys = governance.SHORTCUTS.map((item) => item.key);
  assert.equal(new Set(keys).size, keys.length);
});

test("a QR code has the size and the marks of its version", () => {
  for (const [length, size] of [[14, 21], [15, 25], [120, 45], [213, 57]]) {
    const grid = qrMatrix("a".repeat(length));
    assert.equal(grid.length, size);
    for (const [x, y] of [[0, 0], [size - 7, 0], [0, size - 7]]) {
      const row = (at: number) => grid[y + at].slice(x, x + 7).map(Number).join("");
      assert.deepEqual([0, 1, 2, 3, 4, 5, 6].map(row), ["1111111", "1000001", "1011101", "1011101", "1011101", "1000001", "1111111"]);
    }
  }
  assert.throws(() => qrMatrix("a".repeat(214)));
  assert.ok(qrPath([[true, false]]).startsWith("M4 4h1"));
});
