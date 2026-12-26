// SPDX-License-Identifier: Apache-2.0 OR MIT
//! A gate's settings, read once when the gate is made. Every later line reads the copy made here, so no two places
//! can take one setting two ways. A setting written the wrong way stops the start with a sentence that names the
//! setting, what was given and what is taken. Such a setting used to be taken without a word: `"true"` from a text
//! file asked for a signature and skipped the look at the body, and a limit written as text limited nothing.
//!
//! Left out, or given as `undefined` or `null`, a setting has its default. Nothing here reads a request.

/** What was given, for the sentence that refuses it. */
export function givenAs(v: unknown): string {
  if (v === null || v === undefined) return "nothing";
  if (typeof v === "string") return `${JSON.stringify(v.length > 60 ? `${v.slice(0, 60)}…` : v)} (text)`;
  if (typeof v === "number" || typeof v === "bigint") return `${String(v)} (a number)`;
  if (typeof v === "boolean") return String(v);
  if (typeof v === "function") return "a function";
  return Array.isArray(v) ? "a list" : "an object";
}
const absent = (v: unknown): v is undefined | null => v === undefined || v === null;
const stop = (where: string, name: string, taken: string, v: unknown): never => {
  throw new Error(`${where}: ${name} must be ${taken}. ${givenAs(v)} was given.`);
};

/** The settings as a whole: an object, or nothing. */
export function settingsOf(where: string, given: unknown): Record<string, unknown> {
  if (absent(given)) return {};
  if (typeof given !== "object" || Array.isArray(given)) stop(where, "its settings", "an object", given);
  return given as Record<string, unknown>;
}
/** A yes or a no: exactly `true` or `false`. `"true"`, `1`, `0` and `""` are none of them. */
export function yesNo(where: string, name: string, v: unknown, otherwise: boolean): boolean {
  if (absent(v)) return otherwise;
  if (v !== true && v !== false) stop(where, name, "true or false", v);
  return v as boolean;
}
/** A limit: a whole number, `min` or more. Text, `NaN`, a fraction and `Infinity` are none. */
export function wholeNumber(where: string, name: string, v: unknown, min: number, what: string): number | undefined {
  if (absent(v)) return undefined;
  if (!(Number.isSafeInteger(v) && (v as number) >= min)) stop(where, name, `a whole number of ${what}, ${min} or more`, v);
  return v as number;
}
/** Something to call, where the gate calls it. */
export function aFunction<T>(where: string, name: string, v: unknown): T | undefined {
  if (absent(v)) return undefined;
  if (typeof v !== "function") stop(where, name, "a function", v);
  return v as T;
}
/** A name written in text: a header's, say. */
export function someText(where: string, name: string, v: unknown): string | undefined {
  if (absent(v)) return undefined;
  if (typeof v !== "string" || v.trim() === "") stop(where, name, "text, and not empty", v);
  return v as string;
}
/** An object that has every function the gate will call on it (`get` and `put` of a store, `record` of a log). */
export function withFunctions<T>(where: string, name: string, v: unknown, calls: readonly string[]): T | undefined {
  if (absent(v)) return undefined;
  if ((typeof v !== "object" && typeof v !== "function") || !calls.every((c) => typeof (v as Record<string, unknown>)[c] === "function"))
    stop(where, name, `an object with ${calls.map((c) => `${c}()`).join(" and ")}`, v);
  return v as T;
}
/** The verifier a gate is given, or the function that returns the current one. `Verifier.fromDirectory` answers `null`
 *  for a directory that does not verify against the roots, and a gate made with that fails at its first request. */
export function aVerifier(where: string, v: unknown): void {
  if (absent(v) || (typeof v !== "object" && typeof v !== "function"))
    throw new Error(`${where}: the verifier must be a Verifier, or a function that returns the current one. ${givenAs(v)} was given. ` +
      "Verifier.fromDirectory answers null when the directory does not verify against the roots.");
}
