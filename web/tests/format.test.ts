// Checks of the display helpers. Run with `npm test`; Node executes the TypeScript sources directly.
import assert from "node:assert/strict";
import { test } from "node:test";

// The formatters read the time zone when the module loads, so it is fixed before the import.
process.env.TZ = "UTC";
const format = await import("../src/lib/format.ts");

test("dates are written in the Turkish order and missing values as a dash", () => {
  assert.equal(format.formatDateTime("2026-12-03T08:05:09Z"), "03.12.2026 08:05:09");
  assert.equal(format.formatDate("2026-12-03T08:05:09Z"), "03 Aralık 2026");
  // The separator of a date without a year differs between versions of the locale data.
  assert.match(format.formatDayTime("2026-12-03T08:05:09Z"), /^03[./]12 08:05$/);
  assert.equal(format.formatTime("2026-12-03T08:05:09Z"), "08:05");
  assert.equal(format.formatTimeSeconds("2026-12-03T08:05:09Z"), "08:05:09");
  for (const missing of [null, undefined, ""]) {
    assert.equal(format.formatDateTime(missing), "-");
    assert.equal(format.formatDate(missing), "-");
  }
});

test("elapsed time is rounded down to the largest unit", () => {
  const ago = (seconds: number) => new Date(Date.now() - seconds * 1000).toISOString();
  assert.equal(format.formatRelative(null), "Hiç bağlanmadı");
  assert.equal(format.formatRelative(ago(3)), "Az önce");
  assert.equal(format.formatRelative(ago(42)), "42 sn önce");
  assert.equal(format.formatRelative(ago(119)), "1 dk önce");
  assert.equal(format.formatRelative(ago(2 * 3600 + 5)), "2 sa önce");
  assert.equal(format.formatRelative(ago(3 * 86400 + 5)), "3 gün önce");
  // A computer whose clock is ahead of the browser's must not show a negative duration.
  assert.equal(format.formatRelative(ago(-600)), "Az önce");
});

test("numbers use the Turkish separators and the percent sign comes first", () => {
  assert.equal(format.formatNumber(1234567), "1.234.567");
  assert.equal(format.formatNumber(12.345, 1), "12,3");
  assert.equal(format.formatNumber(0), "0");
  assert.equal(format.formatNumber(null), "-");
  assert.equal(format.formatNumber(undefined), "-");
  assert.equal(format.formatNumber(Number.NaN), "-");
  assert.equal(format.formatPercent(87.46, 1), "%87,5");
  assert.equal(format.formatPercent(0), "%0");
  assert.equal(format.formatPercent(null), "-");
});

test("byte counts move to the next unit at 1024 and stop at the largest one", () => {
  assert.equal(format.formatBytes(0), "0 B");
  assert.equal(format.formatBytes(1023), "1.023 B");
  assert.equal(format.formatBytes(1024), "1 KB");
  assert.equal(format.formatBytes(1536), "1,5 KB");
  assert.equal(format.formatBytes(16 * 1024 ** 3), "16 GB");
  assert.equal(format.formatBytes(5 * 1024 ** 5), "5.120 TB");
  assert.equal(format.formatBytes(null), "-");
  assert.equal(format.formatRate(2048), "2 KB/sn");
  assert.equal(format.formatRate(undefined), "-");
});

test("uptime shows the two largest units", () => {
  assert.equal(format.formatUptime(null), "-");
  assert.equal(format.formatUptime(0), "-");
  assert.equal(format.formatUptime(59), "0 dk");
  assert.equal(format.formatUptime(45 * 60), "45 dk");
  assert.equal(format.formatUptime(3 * 3600 + 7 * 60), "3 sa 7 dk");
  assert.equal(format.formatUptime(2 * 86400 + 5 * 3600 + 59), "2 gün 5 sa");
});

test("risk levels change at the documented scores", () => {
  const level = (score: number) => format.riskLevel(score).severity;
  assert.deepEqual([0, 1, 14, 15, 39, 40, 74, 75, 100].map(level), [
    "info", "low", "low", "medium", "medium", "high", "high", "critical", "critical",
  ]);
  assert.equal(format.riskLevel(0).label, "Risk yok");
});

test("every severity, status and known category has a Turkish label", () => {
  assert.deepEqual(Object.keys(format.SEVERITY_LABEL).sort(), ["critical", "high", "info", "low", "medium"]);
  assert.deepEqual(Object.keys(format.STATUS_LABEL).sort(), ["acknowledged", "open", "resolved"]);
  assert.equal(format.categoryLabel("integrity"), "Dosya Bütünlüğü");
  assert.equal(format.categoryLabel("bilinmeyen-kategori"), "bilinmeyen-kategori");
});

test("the result of an audit log verification is stated as one sentence", () => {
  const sound = { valid: true, entries: 1250, verified: 1250, unchained: 0, broken: null, head: "ab12cd34ef56ab78ffff" };
  assert.deepEqual(format.auditVerdict(sound), {
    ok: true,
    text: "Kayıt zinciri sağlam: 1.250 kayıt doğrulandı. Son özet: ab12cd34ef56ab78",
  });
  assert.equal(
    format.auditVerdict({ ...sound, verified: 3, unchained: 40 }).text,
    "Kayıt zinciri sağlam: 3 kayıt doğrulandı. Zincirden önce yazılmış 40 kayıt denetlenmedi. Son özet: ab12cd34ef56ab78",
  );
  assert.equal(format.auditVerdict({ ...sound, verified: 0, head: "" }).text, "Kayıt zinciri sağlam: 0 kayıt doğrulandı.");

  const changed = format.auditVerdict({ ...sound, valid: false, broken: { id: 17, reason: "content" } });
  assert.equal(changed.ok, false);
  assert.equal(changed.text, "Kayıt zinciri bozuk: 17 numaralı kayıt yazıldıktan sonra değiştirilmiş.");
  assert.match(format.auditVerdict({ ...sound, valid: false, broken: { id: 9, reason: "link" } }).text, /silinmiş veya eklenmiş/);
  assert.match(format.auditVerdict({ ...sound, valid: false, broken: { id: 9, reason: "missing" } }).text, /özet taşımıyor/);
});
