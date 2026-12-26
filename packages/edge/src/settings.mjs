// SPDX-License-Identifier: Apache-2.0 OR MIT
//
// The edge gate's settings, read once when the gate is made. Each setting is read from the caller's object one time,
// and every later line reads the copy made here, so a setting that answers differently the next time it is asked, or
// changes afterwards, changes nothing. A setting written the wrong way stops the start with a sentence that names the
// setting, what was given and what is taken. Such a setting used to be taken without a word: `maxBodyBytes: "1mb"`
// limited nothing, `currency: "false"` switched currency on, a deny entry in capitals denied nobody,
// `createStore({ max: -1 })` never came back, and a clock that gave no number left every check of time to chance.
//
// A setting that is left out (`undefined`) has its default. `null` says "none" where it always did, for something to
// call or to hold (a store, a cache, a log, streams). For a yes or a no, a class, a policy and a limit it is a wrong
// value like any other. Nothing here reads a request.

/** What was given, for the sentence that refuses it. */
export function givenAs(v) {
  if (v === null || v === undefined) return "nothing";
  if (typeof v === "string") return `${JSON.stringify(v.length > 60 ? `${v.slice(0, 60)}…` : v)} (text)`;
  if (typeof v === "number" || typeof v === "bigint") return `${String(v)} (a number)`;
  if (typeof v === "boolean") return String(v);
  if (typeof v === "function") return "a function";
  if (typeof v.then === "function") return "a promise";
  return Array.isArray(v) ? "a list" : "an object";
}
const none = (v) => v === undefined || v === null;
/** A time a check can be held to: a finite number of seconds, 0 or more. A fraction is fine (`Date.now() / 1000`). */
export const isClock = (now) => typeof now === "number" && Number.isFinite(now) && now >= 0;
/** The gate's clock, asked once when the gate is made: it has to give a number then. */
export function clockAtStart(where, now) {
  const t = now();
  if (!isClock(t)) throw new Error(`${where}: now() must give the time in seconds, a number, as Date.now() / 1000 is. ${givenAs(t)} was given back.`);
}
const stop = (where, name, taken, v) => { throw new Error(`${where}: ${name} must be ${taken}. ${givenAs(v)} was given.`); };

/** The settings as a whole: an object, or nothing. */
export function settingsOf(where, given) {
  if (given === undefined) return {};
  if (given === null || typeof given !== "object" || Array.isArray(given)) stop(where, "its settings", "an object", given);
  return given;
}
/** A yes or a no: exactly `true` or `false`. `"true"`, `1`, `0`, `""` and `null` are none of them. */
export function yesNo(where, name, v, otherwise) {
  if (v === undefined) return otherwise;
  if (v !== true && v !== false) stop(where, name, "true or false", v);
  return v;
}
/** A limit: a whole number, `min` or more. Text, `NaN`, a fraction and `Infinity` are none. */
export function wholeNumber(where, name, v, min, what) {
  if (v === undefined) return undefined;
  if (!(Number.isSafeInteger(v) && v >= min)) stop(where, name, `a whole number of ${what}, ${min} or more`, v);
  return v;
}
/** How often to look again: a number of milliseconds, more than 0. A fraction is fine. */
export function aPeriod(where, name, v) {
  if (v === undefined) return undefined;
  if (!(typeof v === "number" && Number.isFinite(v) && v > 0)) stop(where, name, "a number of milliseconds, more than 0", v);
  return v;
}
export function aFunction(where, name, v) {
  if (none(v)) return undefined;
  if (typeof v !== "function") stop(where, name, "a function", v);
  return v;
}
/** An object that has every function the gate will call on it. */
export function withFunctions(where, name, v, calls) {
  if (none(v)) return undefined;
  if (typeof v !== "object" || !calls.every((c) => typeof v[c] === "function"))
    stop(where, name, `an object with ${calls.map((c) => `${c}()`).join(" and ")}`, v);
  return v;
}
/** One of the three freshness classes. */
export function freshnessClass(where, v) {
  const f = v === undefined ? "F2" : v;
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
/** A gate's own policy as it is used: its two members, each read one time and each of the right kind. */
export function policySettings(where, policy) {
  if (policy === undefined) return {};
  // a plain object: a Map or a Date has no `deny` to read, and a policy that says nothing would pass for one
  if (policy === null || typeof policy !== "object" || ![Object.prototype, null].includes(Object.getPrototypeOf(policy)))
    stop(where, "policy", "a plain object, { deny, maxDirectoryAgeS }", policy);
  const deny = policy.deny, age = policy.maxDirectoryAgeS, out = {}; // asked once: what is checked below is what is kept
  if (deny !== undefined) {
    if (!Array.isArray(deny)) stop(where, "policy.deny", "a list of registrar ids, lineages or exact names", deny);
    out.deny = [];
    for (let i = 0; i < deny.length; i++) { // by number, so that a hole in the list is asked like any entry
      const e = deny[i];
      if (typeof e !== "string" || !denyEntryNamesSomething(e))
        throw new Error(`${where}: policy.deny[${i}] is ${givenAs(e)}, and that can match no passport. An entry is a registrar id (registrar-07), a lineage (ainra:registrar-07:acme:billing) or an exact name (ainra:registrar-07:acme:billing@1.0.0), in lower case.`);
      out.deny.push(e);
    }
  }
  if (age !== undefined) out.maxDirectoryAgeS = wholeNumber(where, "policy.maxDirectoryAgeS", age, 0, "seconds");
  return out;
}
/** Every name of the settings, their own and those of a class they were made from, is one the gate knows. What somebody
 *  added to `Object.prototype` is not the caller's setting and is passed over. A proxy that hides its names cannot be
 *  read against the list. */
export function knownNames(where, given, names, elsewhere = []) {
  if (none(given) || typeof given !== "object") return; // what kind it is, settingsOf says
  for (let o = given; o !== null && o !== Object.prototype; o = Object.getPrototypeOf(o))
    for (const k of Object.getOwnPropertyNames(o)) {
      if (k === "constructor" || names.includes(k)) continue;
      const own = elsewhere.includes(k) ? ` "${k}" is an option of the gate itself, beside the policy.` : "";
      throw new Error(`${where}: "${k}" is no option it knows. It knows: ${names.join(", ")}.${own}`);
    }
}
