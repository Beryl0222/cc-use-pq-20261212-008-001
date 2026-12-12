import assert from "node:assert/strict";
import test from "node:test";
import { createHash } from "node:crypto";
import { readLog } from "../src/xml/ledger-reader.js";
import { archive } from "../src/observations/archive.js";
import { fingerprint, serializeEvidence, type Capture } from "../src/observations/schema.js";
import { assess } from "../src/lesson/review.js";
import { issue, verify } from "../src/custody/snapshot.js";
import { studyPacket, certifyPacket } from "../src/custody/transcript.js";
import { locateOrigin } from "../src/observations/reconcile.js";
import { fragments, full, logs, project } from "../examples/fixtures.js";

const hash = (value: string) => createHash("sha256").update(value).digest("hex");
const at = 180;

test("cloud-interrupted lesson: unidentified continuation and cut tail never become deliverable", () => {
  const f = project();
  // A fragment that declares continuation but carries no identifier of its own.
  const noIdentity = Buffer.from("<capture continues='training'>接边片段 &#x1F319;</capture>\n");
  // Tail whose final bytes were lost: opener plus a multibyte label split across
  // an arbitrary read boundary, with no closing tag and no closing log.
  const cutTail = Buffer.concat([
    Buffer.from(`<capture id='lost-tail' session='training' from='150' to='158' signal='80' image='${hash("lost")}'>尾段星雲 `),
    Buffer.from([0xf0, 0x9f]), // first two bytes of a four-byte emoji, then EOF
  ]);
  const damaged = Buffer.concat([
    Buffer.from("<log>\n" + serializeEvidence(f.capture) + "\n" + serializeEvidence(f.sky) + "\n"),
    noIdentity, cutTail,
  ]);

  for (const size of [1, 2, 3, 7, 64, 131072]) {
    const parsed = readLog("field", fragments(damaged, size));
    const whole = readLog("field", [damaged]);
    assert.deepEqual(parsed, whole);
    assert.equal(parsed.bytes, damaged.length);
    // Only the independently identified clip and weather survive.
    assert.deepEqual(parsed.entries.map(row => row.record.id), [f.capture.id, f.sky.id]);
    const reasons = parsed.issues.map(row => row.reason);
    assert.ok(reasons.includes("invalid record identifier")); // no-id continuation
    assert.ok(reasons.some(reason => reason.includes("not valid for encoding utf-8"))); // split multibyte tail
    assert.ok(reasons.includes("incomplete record"));
    assert.ok(reasons.includes("log enclosure incomplete"));
    // Fault diagnostics keep the real physical byte range for later repair.
    assert.ok(parsed.issues.every(issue => issue.from >= 0 && issue.to <= damaged.length && issue.to >= issue.from));
  }

  // The unattributable fragments cannot be located as indexed records.
  const field = readLog("field", fragments(damaged, 1));
  const data = archive([
    readLog("registry", fragments(full([f.session, f.reservation]), 1)),
    field,
    readLog("teacher", fragments(full([f.authorize, f.authorizeGroup, f.captureReview, f.sessionReview]), 1)),
  ]);
  assert.equal(locateOrigin(data, "field", 3).status, "record-not-indexed");
  // The good clip remains independently verifiable from the same damaged source.
  assert.equal(locateOrigin(data, "field", 1).status, "verified-record");
});

test("same-name material from an unrelated exercise disputes identity and blocks delivery", () => {
  const f = project();
  const foreign: Capture = { ...f.capture, label: "练习复用素材（无关练习）" };
  const clean = logs(f.sources, 1);
  const contaminated = logs({ ...f.sources, practice: [foreign] }, 1);

  // The clean, independently identified stations certify normally.
  const report = assess(clean, "training", at);
  assert.equal(report.status, "ready");
  const receipt = issue(clean, "training", at);
  assert.ok(receipt);
  assert.deepEqual(verify(logs(f.sources, 131072), receipt), { valid: true });
  assert.ok(!receipt.witnesses.some(w => w.origin === "practice" || (w.origin === "field" && w.ordinal === 3)));

  // Adding the foreign same-name capture makes the identity disputed and the
  // review no longer definitive, so no receipt can be issued or verified.
  const blocked = assess(contaminated, "training", at);
  assert.equal(blocked.status, "pending");
  assert.ok(blocked.problems.includes("session has competing capture record"));
  assert.deepEqual(blocked.conflicts.map(c => c.id), [f.capture.id]);
  assert.equal(issue(contaminated, "training", at), null);
  assert.deepEqual(verify(contaminated, receipt), { valid: false, reason: "review is no longer definitive" });

  // The classroom packet carries only canonical verified records and replays exactly.
  const packet = studyPacket(clean, receipt, 12 * 1024 * 1024);
  assert.equal(packet.ready, true);
  if (packet.ready) {
    assert.equal(certifyPacket(Buffer.from(packet.xml), receipt).valid, true);
    assert.ok(!packet.xml.includes("lost-tail") && !packet.xml.includes("练习"));
    // A packet one byte over budget is refused, and a truncated packet fails.
    assert.equal(studyPacket(clean, receipt, packet.bytes - 1).ready, false);
    assert.equal(certifyPacket(Buffer.from(packet.xml.slice(0, -3)), receipt).valid, false);
  }
});
