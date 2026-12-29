import assert from "node:assert/strict";
import { test } from "node:test";
import { patternParts, scopeText, share } from "../src/lib/textSearch.ts";

test("the searched records are described, with the limit when it was reached", () => {
  assert.equal(scopeText({ records: 1500, documents: 320, limited: false }), "1.500 kayıt, 320 farklı metin");
  assert.match(scopeText({ records: 20000, documents: 320, limited: true }), /^En yeni 20\.000/);
});

test("the varying places of a pattern are marked", () => {
  assert.deepEqual(patternParts("<*> failed for <*>"), [
    { text: "•••", variable: true },
    { text: " failed for ", variable: false },
    { text: "•••", variable: true },
  ]);
  assert.deepEqual(patternParts("restart"), [{ text: "restart", variable: false }]);
});

test("a share stays between 0 and 100", () => {
  assert.equal(share(5, 10), 50);
  assert.equal(share(12, 10), 100);
  assert.equal(share(1, 0), 0);
});
