// Checks of the texts behind the audit seal and the password policy.
import assert from "node:assert/strict";
import { test } from "node:test";

const { passwordHint, readSeal, sealVerdict } = await import("../src/lib/assurance.ts");

const seal = { format: 1, created_at: "2026-12-28T12:00:00Z", last_id: 9, entries: 8, head: "a".repeat(64) };
const chain = { valid: true, entries: 10, verified: 10, unchained: 0, broken: null, head: "b".repeat(64) };

test("a seal file is recognized and anything else is not", () => {
  assert.deepEqual(readSeal(JSON.stringify(seal)), { format: 1, last_id: 9, entries: 8, head: seal.head });
  for (const text of ["", "null", "[]", "{}", "{bozuk", JSON.stringify({ ...seal, head: "xyz" }), JSON.stringify({ ...seal, last_id: "9" }), JSON.stringify({ ...seal, format: 2 })]) {
    assert.equal(readSeal(text), null, text);
  }
});

test("the comparison with a seal says what happened to the log", () => {
  const result = { valid: true, problem: null, covered: 8, added: 2, sealed_at: null, chain };
  assert.equal(sealVerdict(result), "Mühürle uyuşuyor: mühürlenen 8 kayıt olduğu gibi duruyor. Mühürden sonra 2 kayıt eklendi.");
  assert.match(sealVerdict({ ...result, valid: false, problem: "missing" }), /sondan silinmiş/);
  assert.match(sealVerdict({ ...result, valid: false, problem: "changed" }), /yeniden yazılmış/);
});

test("the password hint follows the policy", () => {
  assert.equal(passwordHint(undefined), "En az 8 karakter");
  assert.match(passwordHint({ min_length: 12, mixed: true, block_common: true, admin_2fa: false }), /^En az 12 karakter; .*en az üçü$/);
});

test("a refused form shows the reason the server gave", async () => {
  const { validationText } = await import("../src/lib/api.ts");
  assert.equal(validationText([{ type: "missing", msg: "Field required" }, { type: "value_error", msg: "Value error, Sürüm bir sayı içermeli" }]), "Sürüm bir sayı içermeli");
  assert.equal(validationText([{ type: "missing", msg: "Field required" }]), "Gönderilen bilgiler geçersiz");
});
