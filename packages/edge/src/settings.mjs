// SPDX-License-Identifier: Apache-2.0 OR MIT
//
// The edge gate's settings, read once when the gate is made. Every later line reads the copy made here. A setting
// written the wrong way stops the start with a sentence that names the setting, what was given and what is taken.
// Such a setting used to be taken without a word: `maxBodyBytes: "1mb"` limited nothing, `currency: "false"` switched
// currency on, a deny entry in capitals denied nobody, and `createStore({ max: -1 })` never came back.
//
// Left out, or given as `undefined` or `null`, a setting has its default. Nothing here reads a request.

/** What was given, for the sentence that refuses it. */
export function givenAs(v) {
  if (v === null || v === undefined) return "nothing";
  if (typeof v === "string") return `${JSON.stringify(v.length > 60 ? `${v.slice(0, 60)}…` : v)} (text)`;
  if (typeof v === "number" || typeof v === "bigint") return `${String(v)} (a number)`;
  if (typeof v === "boolean") return String(v);
  if (typeof v === "function") return "a function";
  return Array.isArray(v) ? "a list" : "an object";
}
const absent = (v) => v === undefined || v === null;
const stop = (where, name, taken, v) => { throw new Error(`${where}: ${name} must be ${taken}. ${givenAs(v)} was given.`); };

/** The settings as a whole: an object, or nothing. */
export function settingsOf(where, given) {
  if (absent(given)) return {};
  if (typeof given !== "object" || Array.isArray(given)) stop(where, "its settings", "an object", given);
  return given;
}
/** A yes or a no: exactly `true` or `false`. `"true"`, `1`, `0` and `""` are none of them. */
export function yesNo(where, name, v, otherwise) {
  if (absent(v)) return otherwise;
  if (v !== true && v !== false) stop(where, name, "true or false", v);
  return v;
}
/** A limit: a whole number, `min` or more. Text, `NaN`, a fraction and `Infinity` are none. */
export function wholeNumber(where, name, v, min, what) {
  if (absent(v)) return undefined;
  if (!(Number.isSafeInteger(v) && v >= min)) stop(where, name, `a whole number of ${what}, ${min} or more`, v);
  return v;
}
export function aFunction(where, name, v) {
  if (absent(v)) return undefined;
  if (typeof v !== "function") stop(where, name, "a function", v);
  return v;
}
/** An object that has every function the gate will call on it. */
export function withFunctions(where, name, v, calls) {
  if (absent(v)) return undefined;
  if ((typeof v !== "object" && typeof v !== "function") || !calls.every((c) => typeof v[c] === "function"))
    stop(where, name, `an object with ${calls.map((c) => `${c}()`).join(" and ")}`, v);
  return v;
}
/** One of the three freshness classes. */
export function freshnessClass(where, v) {
  const f = absent(v) ? "F2" : v;
  if (f !== "F1" && f !== "F2" && f !== "F3") stop(where, "freshness", '"F1", "F2" or "F3"', f);
  return f;
}

const LABEL = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/, VERSION = /^(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*)){0,2}$/;
/** Can a deny entry name any passport at all, as the gate compares it: a registrar id, a lineage, or an exact name? */
function denyEntryNamesSomething(e) {
  if (!e.includes(":")) return LABEL.test(e);
  const [name, version, ...more] = e.split("@"), p = name.split(":");
  if (more.length || (e.includes("@") && !VERSION.test(version ?? ""))) return false;
  return p.length === 4 && p[0] === "ainra" && p.slice(1).every((l) => LABEL.test(l));
}
/** A gate's own policy as it is used: its two members, each of the right kind. */
export function policySettings(where, policy) {
  if (absent(policy)) return {};
  if (typeof policy !== "object" || Array.isArray(policy)) stop(where, "policy", "an object, { deny, maxDirectoryAgeS }", policy);
  const out = {};
  if (!absent(policy.deny)) {
    if (!Array.isArray(policy.deny)) stop(where, "policy.deny", "a list of registrar ids, lineages or exact names", policy.deny);
    policy.deny.forEach((e, i) => {
      if (typeof e !== "string" || !denyEntryNamesSomething(e))
        throw new Error(`${where}: policy.deny[${i}] is ${givenAs(e)}, and that can match no passport. An entry is a registrar id (registrar-07), a lineage (ainra:registrar-07:acme:billing) or an exact name (ainra:registrar-07:acme:billing@1.0.0), in lower case.`);
    });
    out.deny = [...policy.deny];
  }
  if (!absent(policy.maxDirectoryAgeS)) out.maxDirectoryAgeS = wholeNumber(where, "policy.maxDirectoryAgeS", policy.maxDirectoryAgeS, 0, "seconds");
  return out;
}
