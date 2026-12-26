// SPDX-License-Identifier: Apache-2.0 OR MIT
//! A gate's settings, read once when the gate is made. Each setting is read from the caller's object one time, and
//! every later line reads the copy made here, so no two places can take one setting two ways and a setting that
//! changes afterwards changes nothing. A setting written the wrong way stops the start with a sentence that names the
//! setting, what was given and what is taken. Such a setting used to be taken without a word: `"true"` from a text
//! file asked for a signature and skipped the look at the body, and a clock that gave no number switched every check
//! of time off.
//!
//! A setting that is left out (`undefined`) has its default. `null` says "none" where it always did, for something to
//! call or to hold (a store, a log, a function). For a yes or a no and for a limit it is a wrong value like any other.
//! Nothing here reads a request.

/** What was given, for the sentence that refuses it. */
export function givenAs(v: unknown): string {
  if (v === null || v === undefined) return "nothing";
  if (typeof v === "string") return `${JSON.stringify(v.length > 60 ? `${v.slice(0, 60)}…` : v)} (text)`;
  if (typeof v === "number" || typeof v === "bigint") return `${String(v)} (a number)`;
  if (typeof v === "boolean") return String(v);
  if (typeof v === "function") return "a function";
  if (typeof (v as { then?: unknown }).then === "function") return "a promise";
  return Array.isArray(v) ? "a list" : "an object";
}
const none = (v: unknown): v is undefined | null => v === undefined || v === null;
const stop = (where: string, name: string, taken: string, v: unknown): never => {
  throw new Error(`${where}: ${name} must be ${taken}. ${givenAs(v)} was given.`);
};

/** A time a check can be held to: a finite number of seconds, 0 or more. A fraction is fine (`Date.now() / 1000`). */
export function isClock(now: unknown): now is number {
  return typeof now === "number" && Number.isFinite(now) && now >= 0;
}
/** The gate's clock, asked once when the gate is made: it has to give a number then. `async () => …` gives a promise,
 *  and a promise compared with a date answers "no" to every question, so nothing was expired or stale any more. */
export function clockAtStart(where: string, now: (() => number) | undefined): void {
  const t: unknown = (now ?? (() => Date.now() / 1000))();
  if (!isClock(t)) throw new Error(`${where}: now() must give the time in seconds, a number, as Date.now() / 1000 is. ${givenAs(t)} was given back.`);
}

/** The settings as a whole: an object, or left out. */
export function settingsOf(where: string, given: unknown): Record<string, unknown> {
  if (given === undefined) return {};
  if (given === null || typeof given !== "object" || Array.isArray(given)) stop(where, "its settings", "an object", given);
  return given as Record<string, unknown>;
}
/** A yes or a no: exactly `true` or `false`. `"true"`, `1`, `0`, `""` and `null` are none of them. */
export function yesNo(where: string, name: string, v: unknown, otherwise: boolean): boolean {
  if (v === undefined) return otherwise;
  if (v !== true && v !== false) stop(where, name, "true or false", v);
  return v as boolean;
}
/** A limit: a whole number, `min` or more. Text, `NaN`, a fraction, `Infinity` and `null` are none. */
export function wholeNumber(where: string, name: string, v: unknown, min: number, what: string): number | undefined {
  if (v === undefined) return undefined;
  if (!(Number.isSafeInteger(v) && (v as number) >= min)) stop(where, name, `a whole number of ${what}, ${min} or more`, v);
  return v as number;
}
/** How often to look again: a number of milliseconds, more than 0. A fraction is fine, and `null` is the usual period. */
export function aPeriod(where: string, name: string, v: unknown): number | undefined {
  if (none(v)) return undefined;
  if (!(typeof v === "number" && Number.isFinite(v) && v > 0)) stop(where, name, "a number of milliseconds, more than 0", v);
  return v as number;
}
/** Something to call, where the gate calls it. */
export function aFunction<T>(where: string, name: string, v: unknown): T | undefined {
  if (none(v)) return undefined;
  if (typeof v !== "function") stop(where, name, "a function", v);
  return v as T;
}
/** A name written in text: a header's, say. */
export function someText(where: string, name: string, v: unknown): string | undefined {
  if (none(v)) return undefined;
  if (typeof v !== "string" || v.trim() === "") stop(where, name, "text, and not empty", v);
  return v as string;
}
/** An object that has every function the gate will call on it (`get` and `put` of a store, `record` of a log). */
export function withFunctions<T>(where: string, name: string, v: unknown, calls: readonly string[]): T | undefined {
  if (none(v)) return undefined;
  if (typeof v !== "object" || !calls.every((c) => typeof (v as Record<string, unknown>)[c] === "function"))
    stop(where, name, `an object with ${calls.map((c) => `${c}()`).join(" and ")}`, v);
  return v as T;
}
/** The verifier a gate is given: an object with the functions the gate calls on it or, where `orFunction` says so, a
 *  function that returns the current one. `Verifier.fromDirectory` answers `null` for a directory that does not verify
 *  against the roots; `{}`, a promise of a verifier and `null` all failed at the first request, and now stop the start. */
export function aVerifier(where: string, v: unknown, calls: readonly string[], orFunction: boolean): void {
  if (orFunction && typeof v === "function") return;
  if (none(v) || typeof v !== "object" || typeof (v as { then?: unknown }).then === "function"
    || !calls.every((c) => typeof (v as Record<string, unknown>)[c] === "function"))
    throw new Error(`${where}: the verifier must be a Verifier${orFunction ? ", or a function that returns the current one" : ""}. ${givenAs(v)} was given. ` +
      "Verifier.fromDirectory answers null when the directory does not verify against the roots.");
}
/** Every name of the settings, their own and those of a class they were made from, is one the gate knows. A name it
 *  does not know stops the start: a misspelt name used to leave the gate at its default, and nobody was told. What
 *  somebody added to `Object.prototype` is not the caller's setting and is passed over. A proxy that hides its names
 *  cannot be read against the list. */
export function knownNames(where: string, given: unknown, names: readonly string[]): void {
  if (none(given) || typeof given !== "object") return; // what kind it is, settingsOf says
  for (let o: object | null = given as object; o !== null && o !== Object.prototype; o = Object.getPrototypeOf(o))
    for (const k of Object.getOwnPropertyNames(o))
      if (k !== "constructor" && !names.includes(k)) throw new Error(`${where}: "${k}" is no option it knows. It knows: ${names.join(", ")}.`);
}
