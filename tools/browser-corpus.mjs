// SPDX-License-Identifier: Apache-2.0 OR MIT
//
// The SDK file the site serves, run the way a browser runs it, against the vectors.
//
//   node tools/browser-corpus.mjs [FILE.js]      default: site/vendor/ainra-sdk.js
//
// A browser has no `Buffer`, no `process` and no zlib, so the file brings small ones of its own, and only a run without
// Node's shows whether those are right. They were not (22 December 2026): the unpacker took status lists every other
// verifier refuses, and a rebuilt file refused every passport in a browser while each test of it, run in Node, passed.
import { readFileSync, readdirSync } from "node:fs";
import { fileURLToPath, pathToFileURL } from "node:url";
import { resolve } from "node:path";

const ROOT = fileURLToPath(new URL("../", import.meta.url));
const file = resolve(process.argv[2] ?? `${ROOT}site/vendor/ainra-sdk.js`);
const read = (dir, only = () => true) => readdirSync(`${ROOT}vectors/${dir}`).filter((f) => f.endsWith(".json") && f !== "manifest.json" && only(f))
  .map((f) => JSON.parse(readFileSync(`${ROOT}vectors/${dir}/${f}`, "utf8")));
// Every kind of passport vector, four of each kind: `make diff` puts all of them to the same source.
const some = (f) => /-000[0-3]\.json$/.test(f);
// On the 0.10 line the published corpus is the one of 0.10.2, and the main line's vectors for D-131, D-133 and D-145 (g54 to
// g79, d33 to d35, l95 to l97) stand beside the Python tests.
const beside = (only) => read("../packages/sdk-py/tests/data", (f) => only.test(f));
const corpora = { runVector: read("v1", some), runGateVector: [...read("v1-gate"), ...beside(/^g(5[4-9]|6|7)/)], runDecisionVector: [...read("v1-decision"), ...beside(/^d/)],
  runLinkVector: [...read("v1-link"), ...beside(/^l/)], runCurrencyVector: read("v1-currency"), runPresentationVector: read("v1-presentation") };

const node = { exit: process.exit.bind(process) };
delete globalThis.Buffer;
delete globalThis.process;
const { conformance } = await import(pathToFileURL(file).href);

const flat = (v) => JSON.stringify(v, (_, x) => (x && typeof x === "object" && !Array.isArray(x) ? Object.fromEntries(Object.entries(x).sort()) : x));
let asked = 0, wrong = 0;
for (const [run, vectors] of Object.entries(corpora)) {
  for (const v of vectors) {
    let got;
    try { got = conformance[run](v); } catch (e) { got = { threw: String(e?.message ?? e) }; }
    asked++;
    if (flat(got) === flat(v.expect)) continue;
    if (++wrong <= 10) console.error(`  ${v.name}: ${JSON.stringify(got).slice(0, 120)}, and the vector says ${JSON.stringify(v.expect).slice(0, 120)}`);
  }
}
if (wrong || asked < 300) { console.error(`BROWSER CORPUS FAILED — ${wrong} of ${asked} answers of ${file} are not the vectors'`); node.exit(1); }
console.log(`BROWSER CORPUS OK — ${asked} vectors, answered without Node's Buffer as a browser answers them`);
