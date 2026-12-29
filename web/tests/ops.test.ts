// Checks of the helpers behind the live and operational views.
import assert from "node:assert/strict";
import { test } from "node:test";

const ops = await import("../src/lib/ops.ts");

const point = (t: number, cpu: number | null = 1) => ({ t, cpu, mem: 50, recv: 100, sent: null });

test("a live series keeps its window and its order", () => {
  let series = [point(1000), point(2000), point(3000)];
  series = ops.pushPoint(series, point(4500), 2000);
  assert.deepEqual(series.map((item) => item.t), [3000, 4500]);
  // A reading for a moment already present replaces what came after it instead of doubling it.
  assert.deepEqual(ops.pushPoint(series, point(4500, 9), 2000).map((item) => item.cpu), [1, 9]);
});

test("network load is the sum of the measured directions", () => {
  assert.equal(ops.liveValue(point(1), "net"), 100);
  assert.equal(ops.liveValue({ t: 1, cpu: 3, mem: null, recv: null, sent: null }, "net"), null);
  assert.equal(ops.liveValue(point(1, 7), "cpu"), 7);
  assert.equal(ops.liveValue(undefined, "mem"), null);
});

test("a spark line breaks at missing readings", () => {
  assert.equal(ops.sparkPath([0, 50, 100], 100, 20, 100), "M0.0,20.0L50.0,10.0L100.0,0.0");
  assert.equal(ops.sparkPath([10, null, 10], 100, 20, 100), "M0.0,18.0M100.0,18.0");
  assert.equal(ops.sparkPath([500], 100, 20, 100), "");
  assert.equal(ops.sparkPath([1, 2], 100, 20, 0), "");
  assert.equal(ops.sparkPath([0, 900], 10, 20, 100), "M0.0,20.0L10.0,0.0", "values above the scale stay inside");
});

test("tones follow the reported share and the load levels", () => {
  assert.deepEqual([null, 1, 0.5, 0].map(ops.availabilityTone), ["none", "good", "warn", "crit"]);
  assert.deepEqual([null, 10, 80, 95].map(ops.loadTone), ["none", "good", "warn", "crit"]);
});

test("projected days are written in words", () => {
  assert.equal(ops.formatDays(null), "Öngörülmüyor");
  assert.equal(ops.formatDays(0), "Aşıldı");
  assert.equal(ops.formatDays(0.4), "1 günden az");
  assert.equal(ops.formatDays(12.4), "12 gün");
  assert.equal(ops.formatDays(4000), "1 yıldan fazla");
});

test("severity filters and newest-first merging", () => {
  assert.ok(ops.atLeast("critical", "high") && ops.atLeast("info", "info"));
  assert.ok(!ops.atLeast("low", "medium") && !ops.atLeast("bilinmeyen", "low"));
  const merged = ops.mergeNewest([{ id: 3 }, { id: 2 }], [{ id: 3 }, { id: 4 }, { id: 5 }], 3);
  assert.deepEqual(merged.map((item) => item.id), [5, 4, 3]);
});
