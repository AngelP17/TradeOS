import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { generateSampleLedger } from "../src/lib/sampleData.ts";
import { buildMerkleTree, sha256Bytes, stableStringify } from "../../../packages/crypto/src/index.ts";

const hash = (...parts: (string | Uint8Array)[]) => {
  const digest = createHash("sha256");
  for (const part of parts) digest.update(part);
  return "0x" + digest.digest("hex");
};
const bytes = (hex: string) => Buffer.from(hex.slice(2), "hex");

test("SHA256 respects the boundaries of a typed array view", async () => {
  const data = Uint8Array.of(7, 1, 2, 8).subarray(1, 3);
  assert.equal(Buffer.from(await sha256Bytes(data)).toString("hex"), hash(data).slice(2));
});

test("sample ledger is reproducible and independently verifiable", async () => {
  const entries = await generateSampleLedger();
  assert.deepEqual(entries, await generateSampleLedger());
  assert.equal(entries.length, 24);
  let prev: string | null = null;
  for (const [i, entry] of entries.entries()) {
    assert.equal(entry.seq, i + 1);
    assert.equal(entry.prevHash, prev);
    const record = entry.record;
    const event = hash(String(record.schemaVersion), record.domain, stableStringify(record));
    assert.equal(entry.eventHash, event);
    assert.equal(entry.ledgerHash, hash(prev === null ? Buffer.alloc(0) : bytes(prev), bytes(event)));
    if (record.type === "DUTY_CALCULATED") {
      assert.equal(record.sourceEventHash, entries[i - 1].eventHash);
      const cents = BigInt(record.materialValue.replace(".", ""));
      const rate = BigInt(record.dutyRate.split(".")[1]);
      const duty = (cents * rate + 500n) / 1000n;
      assert.equal(record.calculatedDuty, (Number(duty) / 100).toFixed(2));
    }
    if (record.type === "DUTY_SEALED") assert.equal(record.calculationHash, entries[i - 1].eventHash);
    prev = entry.ledgerHash;
  }
  const leaves = entries.map(e => e.ledgerHash);
  const root = await buildMerkleTree(leaves);
  let level: string[] = leaves;
  while (level.length > 1) {
    const next: string[] = [];
    for (let i = 0; i < level.length; i += 2) next.push(hash(bytes(level[i]), bytes(level[i + 1] ?? level[i])));
    level = next;
  }
  assert.equal(root.hash, level[0]);
  const changed = [...leaves];
  changed[0] = hash("tampered") as typeof changed[0];
  assert.notEqual((await buildMerkleTree(changed)).hash, root.hash);
});
