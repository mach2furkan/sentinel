// Checks of the asset register helpers and of the digest that evidence is recorded with.
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { test } from "node:test";

const estate = await import("../src/lib/estate.ts");

const reference = (data: Uint8Array) => createHash("sha256").update(data).digest("hex");

test("the digest agrees with the known values", () => {
  const hex = (text: string) => new estate.Sha256().update(new TextEncoder().encode(text)).hex();
  assert.equal(hex(""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  assert.equal(hex("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
});

test("the digest does not depend on how the data is cut", () => {
  const data = new Uint8Array(randomBytes(1000));
  for (const length of [1, 55, 56, 63, 64, 65, 119, 128, 1000]) {
    const part = data.subarray(0, length);
    assert.equal(new estate.Sha256().update(part).hex(), reference(part), `${length} bytes`);
    for (const step of [1, 7, 64, 100]) {
      const hash = new estate.Sha256();
      for (let at = 0; at < length; at += step) hash.update(part.subarray(at, at + step));
      assert.equal(hash.hex(), reference(part), `${length} bytes in steps of ${step}`);
    }
  }
});

test("a file larger than one piece is read to its end", async () => {
  const data = new Uint8Array(randomBytes(9 * 1024 * 1024 + 13));
  const shares: number[] = [];
  assert.equal(await estate.digestFile(new Blob([data]), (share: number) => shares.push(share)), reference(data));
  assert.equal(shares.length, 3);
  assert.equal(shares.at(-1), 1);
  assert.equal(await estate.digestFile(new Blob([])), reference(new Uint8Array()));
});

test("assets are found by any of their fields", () => {
  const row = { name: "Muhasebe-1", hostname: "PC1", ip_address: "10.0.0.5", owner: "İnsan Kaynakları", location: "Kat 2", asset_no: "D-7", criticality: "high" };
  const rows = [row, { ...row, name: "Depo", owner: "", criticality: "normal" }] as never[];
  assert.equal(estate.filterAssets(rows, " insan", "").length, 1);
  assert.equal(estate.filterAssets(rows, "d-7", "").length, 2);
  assert.equal(estate.filterAssets(rows, "", "normal").length, 1);
  assert.equal(estate.filterAssets(rows, "yok", "").length, 0);
});

test("addresses are split at lines, commas and spaces without repetition", () => {
  assert.deepEqual(estate.splitAddresses("10.0.0.0/8, 192.0.2.1\n\n10.0.0.0/8 ;::1"), ["10.0.0.0/8", "192.0.2.1", "::1"]);
  assert.deepEqual(estate.splitAddresses("  "), []);
});
