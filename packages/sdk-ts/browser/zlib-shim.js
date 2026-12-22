// SPDX-License-Identifier: Apache-2.0 OR MIT
// `inflateSync` for a browser: the one Node builtin @ainra/sdk asks for, to unpack a status list the registrar signed.
//
// zlib (RFC 1950) over deflate (RFC 1951), refusing what Node's own refuses: a wrong checksum, a code that is not one, a
// copy from before the start, a stream that stops early, and one byte more than `maxOutputLength`. Up to 0.10.2 a library
// stood here that cut a longer list off and never looked at the checksum, so a page read lists every other verifier
// refuses (INC-2026-018). `test/inflate.test.mjs` holds this one to Node's, on whole and on damaged streams.

const LENGTH = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
const LENGTH_BITS = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
const DISTANCE = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577];
const DISTANCE_BITS = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];
/** The order a block writes the lengths of its code for lengths in. */
const ORDER = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

const refuse = (why) => { throw new RangeError(`inflate: ${why}`); };

/** A Huffman code, given the length in bits of each symbol (0: unused): how many codes there are of each length, and the
 *  symbols in the order of their codes. A set that leaves codes over is refused, but for a lone code of one bit. */
function huffman(lengths, lone = true) {
  const count = new Uint16Array(16), next = new Uint16Array(16), symbols = new Uint16Array(lengths.length);
  for (const n of lengths) count[n]++;
  count[0] = 0;
  let left = 1, longest = 0;
  for (let n = 1; n < 16; n++) {
    left = left * 2 - count[n];
    if (left < 0) refuse("more codes than there is room for");
    if (count[n]) longest = n;
    if (n < 15) next[n + 1] = next[n] + count[n];
  }
  if (left > 0 && longest > (lone ? 1 : 0)) refuse("a code with holes");
  lengths.forEach((n, symbol) => { if (n) symbols[next[n]++] = symbol; });
  return { count, symbols };
}
const FIXED = [huffman(Array.from({ length: 288 }, (_, i) => (i < 144 ? 8 : i < 256 ? 9 : i < 280 ? 7 : 8))), huffman(Array(32).fill(5))];

export function inflateSync(data, { maxOutputLength = 2 ** 31 } = {}) {
  let at = 0, bit = 0, end = 0, out = new Uint8Array(Math.min(maxOutputLength, 1 << 16));
  const byte = () => (at < data.length ? data[at++] : refuse("the stream stops early"));
  const bits = (n) => {
    let v = 0;
    for (let i = 0; i < n; i++) {
      if (at >= data.length) refuse("the stream stops early");
      v += ((data[at] >> bit) & 1) * 2 ** i;
      if (++bit === 8) { bit = 0; at++; }
    }
    return v;
  };
  const symbol = ({ count, symbols }) => {
    for (let n = 1, code = 0, first = 0, index = 0; n < 16; n++) {
      code = code * 2 + bits(1);
      first *= 2;
      if (code - first < count[n]) return symbols[index + code - first];
      index += count[n];
      first += count[n];
    }
    return refuse("no such code");
  };
  const put = (b) => {
    if (end === maxOutputLength) refuse("more than maxOutputLength");
    if (end === out.length) { const more = new Uint8Array(Math.min(maxOutputLength, end * 2)); more.set(out); out = more; }
    out[end++] = b;
  };

  const method = byte(), flags = byte();
  if ((method * 256 + flags) % 31 || (method & 15) !== 8 || method >> 4 > 7 || flags & 32) refuse("not a zlib stream");

  for (let last = 0; !last; ) {
    last = bits(1);
    const kind = bits(2);
    if (kind === 3) refuse("no such block");
    if (kind === 0) {
      if (bit) { bit = 0; at++; }
      const size = byte() + byte() * 256;
      if (size + byte() + byte() * 256 !== 0xffff) refuse("a block of two sizes");
      for (let i = 0; i < size; i++) put(byte());
      continue;
    }
    let [literals, distances] = FIXED;
    if (kind === 2) {
      const many = bits(5) + 257, far = bits(5) + 1, shown = bits(4) + 4;
      if (many > 286 || far > 30) refuse("more symbols than there are");
      const lengths = Array(19).fill(0);
      for (let i = 0; i < shown; i++) lengths[ORDER[i]] = bits(3);
      const code = huffman(lengths, false), all = [];
      while (all.length < many + far) {
        const s = symbol(code);
        if (s < 16) { all.push(s); continue; }
        if (s === 16 && !all.length) refuse("nothing to repeat");
        const [value, times] = s === 16 ? [all.at(-1), 3 + bits(2)] : [0, s === 17 ? 3 + bits(3) : 11 + bits(7)];
        if (all.length + times > many + far) refuse("more lengths than symbols");
        for (let i = 0; i < times; i++) all.push(value);
      }
      if (!all[256]) refuse("a block without an end");
      literals = huffman(all.slice(0, many));
      distances = huffman(all.slice(many));
    }
    for (let s; (s = symbol(literals)) !== 256; ) {
      if (s < 256) { put(s); continue; }
      if (s > 285) refuse("no such length");
      const size = LENGTH[s - 257] + bits(LENGTH_BITS[s - 257]);
      const d = symbol(distances);
      if (d > 29) refuse("no such distance");
      const back = DISTANCE[d] + bits(DISTANCE_BITS[d]);
      if (back > end) refuse("a copy from before the start");
      for (let i = 0; i < size; i++) put(out[end - back]);
    }
  }

  if (bit) at++;
  let a = 1, b = 0;
  for (let i = 0; i < end; i++) { a = (a + out[i]) % 65521; b = (b + a) % 65521; }
  for (const sum of [b >> 8, b & 255, a >> 8, a & 255]) if (byte() !== sum) refuse("the checksum is another one");
  return out.subarray(0, end);
}
