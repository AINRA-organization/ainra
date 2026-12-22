// SPDX-License-Identifier: Apache-2.0 OR MIT
// The browser's `inflateSync` (browser/zlib-shim.js) is ours, so it is held to Node's: the same bytes, or refused by both,
// on whole streams of every kind and on the same streams damaged.
import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { deflateSync, inflateSync as nodes } from "node:zlib";
import { inflateSync as ours } from "../browser/zlib-shim.js";

let at = 0;
const word = () => createHash("sha256").update(`inflate/${at++}`).digest().readUInt32LE(0); // the same streams every run
const below = (n) => word() % n;
const read = (f) => (z, max) => { try { return Buffer.from(f(z, { maxOutputLength: max })).toString("hex"); } catch (e) { if (e instanceof TypeError) throw e; return "refused"; } };
const same = (z, max, what) => { const want = read(nodes)(z, max); assert.equal(read(ours)(z, max), want, `${what}: ${Buffer.from(z).toString("hex").slice(0, 200)}`); return want !== "refused"; };

/** Bytes of four kinds: nothing but zeros (a list of nobody revoked), noise, repetition, and few letters. */
const plain = (n, kind = below(4)) => Buffer.from(Array.from({ length: n }, (_, i) => (kind === 0 ? 0 : kind === 1 ? word() & 255 : kind === 2 ? 97 + (i % 7) : word() & 3)));
const packed = (raw) => deflateSync(raw, { level: below(10), strategy: below(5), windowBits: 9 + below(7) });

test("whole streams: every strategy, level and window, up to the last byte the bound allows", () => {
  for (let i = 0; i < 400; i++) {
    const raw = plain(i < 390 ? 1 + below(300) : 40_000 + below(40_000));
    const z = packed(raw);
    assert.equal(read(ours)(z, raw.length), raw.toString("hex"));
    assert.equal(read(ours)(z, raw.length - 1), "refused", "one byte more than the bound");
    assert.ok(same(Buffer.concat([z, plain(1 + below(8), 1)]), raw.length, "bytes after the end"));
  }
});

test("damaged streams: a bit turned, bytes replaced, cut short, a header of noise", () => {
  let good = 0, all = 0;
  for (let i = 0; i < 6000; i++) {
    const raw = plain(1 + below(120));
    let z = Buffer.from(packed(raw));
    const how = i % 6;
    if (how === 0) z[below(z.length)] ^= 1 << below(8);
    if (how === 1) for (let k = 0; k < 3; k++) z[2 + below(z.length - 2)] = word() & 255;
    if (how === 2) z = z.subarray(0, below(z.length));
    if (how === 3) z = Buffer.concat([Buffer.from([0x78, 0x01, 5 | ((word() & 31) << 3)]), plain(4 + below(80), 1)]); // a block that brings its own codes
    if (how === 4) for (let k = 2; k < Math.min(z.length, 30); k++) if (below(4) === 0) z[k] = word() & 255;
    if (how === 5) z = Buffer.concat([Buffer.from([0x78, 0x9c]), plain(1 + below(60), 1)]);
    good += same(z, raw.length + 8, `stream ${i}`);
    all++;
  }
  assert.ok(all - good > 5000, `${good} of ${all} still read: the damage should show`);
});

test("a list of two million bytes, and one entry past the most a list may have", () => {
  const most = 2 ** 21;
  assert.equal(ours(deflateSync(Buffer.alloc(most)), { maxOutputLength: most + 8 }).length, most);
  assert.throws(() => ours(deflateSync(Buffer.alloc(most + 9)), { maxOutputLength: most + 8 }), RangeError);
});
