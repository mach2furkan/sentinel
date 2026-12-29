// Checks of the helpers behind the investigation workbench.
import assert from "node:assert/strict";
import { test } from "node:test";

const workbench = await import("../src/lib/workbench.ts");

test("tags are normalized like the server does", () => {
  assert.equal(workbench.normalizeTag("  KRİTİK "), "kritik");
  assert.equal(workbench.normalizeTag("muhasebe-2.kat_a"), "muhasebe-2.kat_a");
  assert.equal(workbench.normalizeTag("iki kelime"), null);
  assert.equal(workbench.normalizeTag(""), null);
  assert.equal(workbench.normalizeTag("a".repeat(33)), null);
});

test("suggestions leave out the tags a host already has", () => {
  const known = ["birim", "kritik", "sunucu"];
  assert.deepEqual(workbench.suggestTags(known, ["kritik"], ""), ["birim", "sunucu"]);
  assert.deepEqual(workbench.suggestTags(known, [], "SUN"), ["sunucu"]);
});

test("a heat map cell is shaded by its share of the busiest one", () => {
  assert.equal(workbench.heatShade(0, 10), 0);
  assert.equal(workbench.heatShade(10, 10), 100);
  assert.ok(workbench.heatShade(1, 1000) >= 12);
  assert.equal(workbench.heatShade(5, 0), 0);
});

test("hours and hashes are written compactly", () => {
  assert.equal(workbench.hourRange(0), "00:00-01:00");
  assert.equal(workbench.hourRange(23), "23:00-00:00");
  assert.equal(workbench.shortHash("0123456789abcdef"), "0123456789ab…");
  assert.equal(workbench.shortHash(null), "-");
});

test("a deep link chooses what to trace", () => {
  assert.deepEqual(workbench.traceTarget("?user=ayse"), { mode: "user", value: "ayse" });
  assert.deepEqual(workbench.traceTarget("?ip=10.0.0.1"), { mode: "address", value: "10.0.0.1" });
  assert.deepEqual(workbench.traceTarget("?ip="), { mode: "address", value: "" });
  assert.deepEqual(workbench.traceTarget(""), { mode: "user", value: "" });
});

test("the alert picker hides linked alerts and filters by text", () => {
  const alert = (id: number, title: string, hostname: string | null) => ({
    id, title, hostname, severity: "high" as const, rule_key: `evt.${id}`,
  });
  const alerts = [alert(1, "Güvenlik duvarı kapalı", "İZMİR-PC"), alert(2, "Yeni servis", null)];
  assert.deepEqual(workbench.pickableAlerts(alerts, [1], "").map((a) => a.id), [2]);
  assert.deepEqual(workbench.pickableAlerts(alerts, [], "izmir").map((a) => a.id), [1]);
  assert.deepEqual(workbench.pickableAlerts(alerts, [], "evt.2").map((a) => a.id), [2]);
});
