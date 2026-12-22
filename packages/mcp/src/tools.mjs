// SPDX-License-Identifier: Apache-2.0 OR MIT
// @ainra/mcp — the AINRA tools an agent calls natively. Each tool maps 1:1 onto an EXISTING surface (the published
// @ainra/sdk verifier, the registrar's public record, the ainra CLI / registrar write API) — NO new protocol
// semantics. Read-only tools are marked; write/destructive tools require an explicit `confirm: true`. Zero telemetry:
// the only network calls are to the AINRA_TARGET the operator configured. One config field selects the target:
//   AINRA_TARGET=genesis-out           → a LOCAL registrar dir (genesis-local / `ainra init` output) via the CLI
//   AINRA_TARGET=http://127.0.0.1:8091 → a network the operator controls (lookup/status read-only; issue/renew/revoke
//                                        need AINRA_STAGE_ISSUE_TOKEN — never touch a registrar you don't hold keys for)
import { readFileSync, existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { execFileSync } from "node:child_process";
import { Verifier, verdictEvent, serializeVerdictEvent, linkFromIndex, presentedKeyThumbprint, strictB64u } from "@ainra/sdk";  // file:../sdk-ts in a checkout; ^x.y.z when published
export { verdictEvent, serializeVerdictEvent }; // one event shape across CLI, middleware, MCP (docs/PRESENTATION.md)

const ROOT = fileURLToPath(new URL("../../../", import.meta.url));
// Installed from a registry there is no monorepo around this file, so everything it needs at import time must
// live inside the package. `src/reasons.json` is a committed copy of `docs/reasons.json`, held byte-identical by
// `make reasons-check`; the canonical file still wins in a checkout so a working tree is never stale.
const REASONS = JSON.parse(
  readFileSync(
    (() => {
      const canonical = ROOT + "docs/reasons.json";
      return existsSync(canonical) ? canonical : fileURLToPath(new URL("./reasons.json", import.meta.url));
    })(),
    "utf8",
  ),
);
const TARGET = process.env.AINRA_TARGET || "genesis-out";
const isUrl = (t) => /^https?:\/\//.test(t);
// The CLI is a compiled binary and cannot ship inside an npm tarball, so it is LOCATED, not bundled, in the order
// an operator would expect: an explicit path, then whatever `ainra` is on PATH, then a monorepo build. Absent all
// three the URL target still serves every read-only tool — only the local-dir and write paths need a binary.
const CLI_SOURCES = [
  ["AINRA_CLI", process.env.AINRA_CLI || null],
  ["PATH", (() => {
    // stdio: stderr ignored — `which` prints "no ainra in ..." on a miss, and a miss is an ordinary outcome here,
    // not an error worth putting on an MCP server's stderr at startup.
    try { return execFileSync(process.platform === "win32" ? "where" : "which", ["ainra"], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).split("\n")[0].trim() || null; }
    catch { return null; }
  })()],
  ["checkout", ROOT + "target/release/ainra"],
];
const BIN = (CLI_SOURCES.find(([, p]) => p && existsSync(p)) || [null, null])[1];
const gloss = (v) => (v.verdict === "valid" ? REASONS.valid : REASONS[v.reason] || "");

const NO_CLI =
  'no ainra CLI found. This tool drives a LOCAL registrar directory, which needs the binary. Provide it in any of ' +
  'three ways: set AINRA_CLI=/path/to/ainra, put `ainra` on PATH, or build it in a checkout ' +
  '(`cargo build --release -p ainra-cli-rs`). Reads against a URL target need no binary — set ' +
  'AINRA_TARGET=https://<your-network> instead.';

function cli(args) {
  if (!BIN) throw new Error(`${NO_CLI}\n(AINRA_TARGET is currently "${TARGET}")`);
  try { return execFileSync(BIN, args, { encoding: "utf8", timeout: 15000 }); }
  catch (e) {
    const out = (e.stderr || e.stdout || e.message || "").toString().trim();
    throw new Error(`${out}\n(ran the CLI at ${BIN}; AINRA_TARGET must be a registrar dir you control — currently "${TARGET}")`);
  }
}
async function getJson(path) {
  let r;
  try {
    r = await fetch(TARGET.replace(/\/$/, "") + path, { signal: AbortSignal.timeout(5000) });
  } catch {
    throw new Error(`cannot reach the target at ${TARGET} — is it up? Start one with \`make stage-up\` (staging) or set AINRA_TARGET to a running network / local registrar dir.`);
  }
  if (!r.ok) throw new Error(`target ${TARGET} returned HTTP ${r.status} for ${path} — check AINRA_TARGET points at a live AINRA network.`);
  return r.json();
}
// One AINRA_TARGET, either shape: an artifact server publishes /registry.json (many registrars, read-only); a
// registrar daemon serves /export (its own records) + the write API. Agents get the SAME read surface from both.
async function readRegistry() {
  try { return await getJson("/registry.json"); } catch { /* fall through to the registrar-daemon shape */ }
  const ex = await getJson("/export");
  return {
    generated_window: { verified_at: ex.verified_at },
    registrars: [ex],
    totals: { registrars: 1, issued: (ex.records || []).length, revoked: (ex.records || []).filter((e) => e.record.revoked).length },
  };
}
async function postJson(path, body, what) {
  const token = process.env.AINRA_STAGE_ISSUE_TOKEN || "";
  const r = await fetch(TARGET.replace(/\/$/, "") + path, {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(10000),
  });
  const text = await r.text();
  if (!r.ok) throw new Error(`registrar ${what} returned HTTP ${r.status}: ${text.slice(0, 160)} — a write to a network registrar needs AINRA_STAGE_ISSUE_TOKEN (the operator's bearer token).`);
  try { return JSON.parse(text); } catch { return { raw: text }; }
}
function requireConfirm(input, tool) {
  if (input.confirm !== true)
    throw new Error(`${tool} is a WRITE operation against a registrar you control. Re-call with \`confirm: true\` to proceed. Nothing was changed.`);
}

// ── the tools (def + handler). handler(input) → a plain object; the server wraps it as MCP content. ──
export const TOOLS = [
  {
    name: "ainra_verify",
    title: "Verify an AINRA passport",
    description: "Decide whether a presentation someone handed you verifies. Pass the `presentation` with the signed `directory` and the two `roots` you trust (omit them and a URL target's own are fetched): the directory is checked against both roots, the status list against the registrar's status key, and the clock, the freshness class and the audience are YOURS — nothing a presenter put in the bundle is believed. Returns `decision` (accept or refuse), the verdict, and the named reason in plain words. Read-only. If the bundle carries an ADR-019 instance credential (a RUNNING COPY of an agent), pass your own `audience`; an empty audience refuses every instance credential. (Replaying a conformance vector is not this tool's job: use `@ainra/sdk/conformance`.)",
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: "object",
      properties: {
        presentation: { type: "object", description: "The presentation bundle to verify, exactly as the presenter sent it." },
        directory: { type: "object", description: "The dual-root-signed directory (directory.json) of the network you trust." },
        roots: { type: "object", description: "The two ceremony root keys, { root_ed25519, root_slh } (roots.json). Obtain them out of band — never from the presenter." },
        audience: { type: "string", description: "YOUR audience (ADR-019), e.g. https://api.example. Required to accept an instance credential; a presenter can never supply it. Omit for plain passport bundles." },
        freshness: { type: "string", enum: ["F1", "F2", "F3"], description: "How old a status publication you accept: F1 30 s, F2 5 min (default), F3 24 h. Yours, never the bundle's." },
        policy: {
          type: "object", additionalProperties: false,
          description: "YOUR own policy (D-100), optional. `deny`: registrar ids, lineages or exact names you refuse even when genuine. `max_directory_age_s`: refuse when the signed directory is older than this (off unless set, so offline use keeps working). It only ever turns accept into refuse, with the reason denied_by_policy.",
          properties: { deny: { type: "array", items: { type: "string" } }, max_directory_age_s: { type: "integer", minimum: 0 } },
        },
        now: { type: "integer", description: "Your clock, unix seconds. Defaults to this server's clock. Never read from the bundle." },
      },
      required: ["presentation"],
    },
    async handler(input) {
      const INSTANCE_REASONS = ["instance_expired", "instance_scope_exceeds", "instance_sig_invalid", "instance_pop_invalid"];
      // Report the instance layer DISTINCTLY: an agent reading this must be able to tell "the running copy is not
      // entitled" from "the lineage is not trusted", because the two have different remedies — renew the copy, or
      // stop using the passport.
      const instanceReport = (presentation, v, audience) => {
        const inst = presentation?.instance ?? null; // `null` is JSON, and no presentation
        if (!inst) return { presented: false };
        const atInstance = Boolean(v.reason && INSTANCE_REASONS.includes(v.reason));
        return {
          presented: true,
          iid: inst.iid ?? null,
          expires: inst.exp ?? null,
          audience: audience || null,
          layer: atInstance ? "instance" : v.verdict === "valid" ? "ok" : "passport",
          note: atInstance
            ? "the RUNNING COPY is not entitled — the passport may be fine; mint a fresh instance credential"
            : v.verdict === "valid" ? null
            : "the failure is at the passport layer, not the running copy — the lineage itself did not verify",
        };
      };

      // Fixture mode was removed in 0.6.0 (PLAN-M48 step 7). It replayed a vector by believing the bundle's own clock,
      // class and status list; an agent that reached for it to decide trust would have been told a revoked presenter
      // was valid (D-074). Conformance replay lives in `@ainra/sdk/conformance`, where the import says what it is.
      if (input.anchors !== undefined || input.fixture !== undefined)
        throw new Error("ainra_verify no longer replays conformance vectors (fixture mode was removed in 0.6.0): it only decides, against a signed `directory` and its `roots`. To replay a vector, use `@ainra/sdk/conformance` or `ainra verify`. Nothing was verified.");

      // ── gate mode: what a verifier decides. The directory against both roots; the status against the registrar's
      // status key; the clock, the class and the audience from the CALLER. ─────────────────────────────────────────
      let { directory, roots } = input;
      let trust = "the directory and roots you passed";
      if (directory === undefined && roots === undefined) {
        if (!isUrl(TARGET))
          throw new Error("ainra_verify needs the trust to verify against: pass the signed `directory` and the `roots`, or set AINRA_TARGET to the URL of a network that publishes /directory.json and /roots.json. Nothing was verified.");
        [directory, roots] = [await getJson("/directory.json"), await getJson("/roots.json")];
        trust = `directory.json and roots.json fetched from AINRA_TARGET (${TARGET})`;
      }
      if (!directory || !roots || typeof roots.root_ed25519 !== "string" || typeof roots.root_slh !== "string")
        throw new Error("ainra_verify needs BOTH `directory` and `roots` ({ root_ed25519, root_slh }). Nothing was verified.");
      const freshness = input.freshness ?? "F2";
      if (!["F1", "F2", "F3"].includes(freshness)) throw new Error("freshness must be F1, F2 or F3. Nothing was verified.");
      const audience = input.audience ?? "";
      const pol = input.policy ?? {};
      if (pol.deny !== undefined && !(Array.isArray(pol.deny) && pol.deny.every((e) => typeof e === "string"))) throw new Error("policy.deny must be a list of registrar ids, lineages or names. Nothing was verified.");
      if (pol.max_directory_age_s !== undefined && !(Number.isInteger(pol.max_directory_age_s) && pol.max_directory_age_s >= 0)) throw new Error("policy.max_directory_age_s must be a whole number of seconds. Nothing was verified.");
      const verifier = Verifier.fromDirectoryB64(directory, roots.root_ed25519, roots.root_slh, freshness, false, audience, { deny: pol.deny, maxDirectoryAgeS: pol.max_directory_age_s });
      if (!verifier)
        throw new Error("the directory does not verify against the roots — nothing in it can be trusted, so nothing was verified.");
      const now = Number.isInteger(input.now) ? input.now : Math.floor(Date.now() / 1000);
      const v = verifier.verify(input.presentation, now);
      return {
        mode: "gate",
        decision: v.verdict === "valid" ? "accept" : "refuse",
        verdict: v.verdict,
        reason: v.reason ?? null,
        explanation: gloss(v),
        event: verdictEvent(input.presentation, v, now),
        policy: { now, freshness, audience: audience || null, trust },
        instance: instanceReport(input.presentation, v, audience),
      };
    },
  },
  {
    name: "ainra_verify_link",
    title: "Who stands behind this agent key?",
    description: "AINRA Link (D-078): after you have verified a signature with an agent's key — Ed25519, secp256k1 as ES256K (D-082), P-256 as ES256 (D-108), or RSA as RS256 or PS256 (D-112) — ask which accountable operator stands behind that key and whether the link is still good. Pass the key (`key`, base64url), and either the `link` as a gate receives it, or the registrar's link `index` (GET /links) and its signed `status` publication (GET /status-list), from which the link for your key is found. Trust is YOURS: the signed `directory` and the two `roots` (omit both to use AINRA_TARGET's). The status list is authenticated before it is read; the clock, freshness class and capability are yours. Returns `decision` (accept or refuse), the operator and passport on accept, or the named reason. Read-only. A key with no link at all is refused as not_linked. ISSUER LINKS (D-110): if the key signed a TOKEN (a JWT from an identity system) and not the request itself, also pass `issuer`: the issuer name written in that token (`iss`), which you have already matched to the key from the keys that issuer publishes. Accept then means the ISSUER has an accountable operator and is not revoked; it says nothing about the agent the token names. Never take the key from a link: find the link by the key.",
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: "object",
      properties: {
        key: { type: "string", description: "The public key (base64url) you ALREADY verified the signature with: 32 bytes for Ed25519, the 33-byte compressed point for ES256K (secp256k1), the 65-byte uncompressed point (0x04 || x || y) for ES256 (P-256), the DER SubjectPublicKeyInfo of a 2048- to 4096-bit key with exponent 65537 for RS256 and PS256." },
        link: { type: "object", description: "The link as a gate receives it (an index entry with the checkpoint and the signed status publication)." },
        index: { type: "object", description: "Instead of `link`: the registrar's whole link index (GET /links)." },
        status: { type: "object", description: "With `index`: the registrar's signed status publication (GET /status-list)." },
        directory: { type: "object", description: "The dual-root-signed directory of the network you trust." },
        roots: { type: "object", description: "The two ceremony root keys, { root_ed25519, root_slh }, obtained out of band." },
        capability: { type: "string", description: "The capability the request exercises, if the link may be narrowed (e.g. read:invoices)." },
        issuer: { type: "string", description: "Only when the key signed a TOKEN, not the request: the issuer name written in that token (`iss`). Leave it out when the key signed the request itself. A link answers for one use only; the other is refused as sig_invalid." },
        freshness: { type: "string", enum: ["F1", "F2", "F3"], description: "How old a status publication you accept: F1 30 s, F2 5 min (default), F3 24 h." },
        now: { type: "integer", description: "Your clock, unix seconds. Defaults to this server's clock." },
      },
      required: ["key"],
    },
    async handler(input) {
      const keyBytes = typeof input.key === "string" ? strictB64u(input.key) : null;
      if (!keyBytes) throw new Error("`key` must be base64url. Nothing was verified.");
      // By length, as every verifier: 32 bytes Ed25519, 33 a compressed secp256k1 point (D-082), 65 an uncompressed
      // P-256 point (D-108), longer an RSA key as its canonical DER SubjectPublicKeyInfo (D-112). Any other key is
      // refused by name, as the core refuses it — not an input error, a decision.
      if (keyBytes.length !== 32 && keyBytes.length !== 33 && presentedKeyThumbprint(keyBytes) === null)
        return { decision: "refuse", verdict: "invalid", reason: "schema_violation" };
      let link = input.link;
      if (link === undefined) {
        if (!input.index || !input.status) throw new Error("pass either `link`, or both `index` (GET /links) and `status` (GET /status-list). Nothing was verified.");
        const tp = presentedKeyThumbprint(keyBytes);
        link = tp === null ? null : linkFromIndex(input.index, input.status, tp);
        if (!link)
          return { decision: "refuse", verdict: "invalid", reason: "not_linked",
                   explanation: "This key has no link at this registrar: a valid signature from it is not, by itself, an accountable operator." };
      }
      let { directory, roots } = input;
      let trust = "the directory and roots you passed";
      if (directory === undefined && roots === undefined) {
        if (!isUrl(TARGET))
          throw new Error("ainra_verify_link needs the trust to verify against: pass the signed `directory` and the `roots`, or set AINRA_TARGET to the URL of a network that publishes /directory.json and /roots.json. Nothing was verified.");
        [directory, roots] = [await getJson("/directory.json"), await getJson("/roots.json")];
        trust = `directory.json and roots.json fetched from AINRA_TARGET (${TARGET})`;
      }
      if (!directory || !roots || typeof roots.root_ed25519 !== "string" || typeof roots.root_slh !== "string")
        throw new Error("ainra_verify_link needs BOTH `directory` and `roots` ({ root_ed25519, root_slh }). Nothing was verified.");
      const freshness = input.freshness ?? "F2";
      if (!["F1", "F2", "F3"].includes(freshness)) throw new Error("freshness must be F1, F2 or F3. Nothing was verified.");
      const verifier = Verifier.fromDirectoryB64(directory, roots.root_ed25519, roots.root_slh, freshness);
      if (!verifier) throw new Error("the directory does not verify against the roots — nothing in it can be trusted, so nothing was verified.");
      const now = Number.isInteger(input.now) ? input.now : Math.floor(Date.now() / 1000);
      if (input.issuer !== undefined && typeof input.issuer !== "string") throw new Error("`issuer` must be a string: the issuer name in the token you verified. Nothing was verified.");
      const v = verifier.verifyLink(link, keyBytes, now, input.capability, input.issuer);
      // An issuer link (D-110): the name is the issuer's own text, so it is returned as a field and never written
      // into the explanation.
      if (v.verdict === "valid" && v.issuer !== undefined)
        return { decision: "accept", verdict: "valid", operator: v.operator, passport: v.passport, registrar: v.registrar, scope: v.scope, issuer: v.issuer,
                 explanation: `Operator "${v.operator}" (${v.passport}) answers for the issuer in \`issuer\`, and that link has not been revoked. This is about the issuer only: it does not vouch for the agent the token names.`,
                 policy: { now, freshness, capability: input.capability ?? null, trust } };
      return v.verdict === "valid"
        ? { decision: "accept", verdict: "valid", operator: v.operator, passport: v.passport, registrar: v.registrar, scope: v.scope,
            explanation: `This key acts for operator "${v.operator}" under ${v.passport}, and the link has not been revoked.`,
            policy: { now, freshness, capability: input.capability ?? null, trust } }
        : { decision: "refuse", verdict: "invalid", reason: v.reason, explanation: gloss(v), policy: { now, freshness, capability: input.capability ?? null, trust } };
    },
  },
  {
    name: "ainra_lookup",
    title: "Look up a public record",
    description: "Resolve an AINRA name to its public record (tier, authority, standing, carried verdict) from the configured target's directory + log. Read-only.",
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: { type: "object", properties: { name: { type: "string", description: "The subject name, e.g. ainra:registrar-07:acme:invoicing@4.2.1" } }, required: ["name"] },
    async handler(input) {
      if (isUrl(TARGET)) {
        const reg = await readRegistry();
        for (const R of reg.registrars) for (const e of R.records)
          if (e.record.sub === input.name)
            return { name: e.record.sub, registrar: R.registrar, tier: e.record.tier, authority: e.record.auth_class, standing: e.record.revoked ? "revoked" : "active", verdict: e.verdict.verdict, reason: e.verdict.reason ?? null };
        throw new Error(`no record for "${input.name}" in the target's registry — list what exists with ainra_status, or issue it with ainra_issue.`);
      }
      const out = cli(["present", TARGET, input.name]);
      const rec = JSON.parse(out);
      return { name: rec.sub, registrar: rec.registrar, tier: rec.tier, authority: rec.auth_class, standing: rec.revoked ? "revoked" : "active" };
    },
  },
  {
    name: "ainra_status",
    title: "Status / freshness of the target",
    description: "Report the target's current head: network + root label, registrar count, and the verification window (freshness). Read-only.",
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: { type: "object", properties: {} },
    async handler() {
      if (isUrl(TARGET)) {
        let health = null;
        try { health = await getJson("/health"); } catch { /* artifact servers have no /health — registry totals still tell the story */ }
        const reg = await readRegistry();
        return {
          target: TARGET,
          network: health?.network ?? "staging", root: health?.root ?? "test-root",
          registrar: health?.registrar, write_auth: health?.write_auth,
          registrars: reg.totals.registrars, issued: reg.totals.issued, revoked: reg.totals.revoked,
          lineages: reg.registrars.flatMap((R) => R.records.map((e) => e.record.sub)),
          verified_at: reg.generated_window.verified_at, freshness: "F3", telemetry: "none",
        };
      }
      return { target: TARGET, mode: "local registrar dir", note: "use ainra_lookup <name> to read a record; ainra_status is fullest against a network target.", telemetry: "none" };
    },
  },
  {
    name: "ainra_issue",
    title: "Issue a passport (writes to a registrar you control)",
    description: "Issue a new passport on the configured registrar (a LOCAL dir via the ainra CLI, or a network registrar you hold the write token for). WRITE operation: requires `confirm: true`.",
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
    inputSchema: {
      type: "object",
      properties: {
        operator: { type: "string" }, lineage: { type: "string" }, version: { type: "string" },
        tier: { type: "string", default: "L2" }, auth: { type: "string", default: "A2" },
        capabilities: { type: "array", items: { type: "string" } },
        confirm: { type: "boolean", description: "Must be true — this writes to your registrar." },
      },
      required: ["operator", "lineage", "version", "confirm"],
    },
    async handler(input) {
      requireConfirm(input, "ainra_issue");
      const caps = input.capabilities?.length ? input.capabilities : ["read:data"];
      if (isUrl(TARGET)) {
        const body = { operator: input.operator, lineage: input.lineage, version: input.version, tier: input.tier || "L2", auth_class: input.auth || "A2", principal_proof: "deadbeef" + input.lineage, capabilities: caps, scope_ceiling: caps, hops: [] };
        const rec = await postJson("/issue", body, "issue");
        return { issued: rec.sub ?? rec.record?.sub ?? `${input.operator}:${input.lineage}@${input.version}`, tier: rec.tier ?? body.tier, via: TARGET };
      }
      const args = ["issue", TARGET, "--operator", input.operator, "--lineage", input.lineage, "--version", input.version, "--tier", input.tier || "L2", "--auth", input.auth || "A2"];
      for (const c of caps) args.push("--cap", c);
      const out = cli(args).trim();
      return { issued: out.split("\n")[0].replace(/^issued /, ""), detail: out };
    },
  },
  {
    name: "ainra_renew",
    title: "Renew a passport (writes to a registrar you control)",
    description: "Reissue a lineage with a fresh validity window (ADR-017 renewal, prev_leaf continuity). WRITE operation: requires `confirm: true`.",
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
    inputSchema: { type: "object", properties: { sub: { type: "string" }, version: { type: "string" }, confirm: { type: "boolean" } }, required: ["sub", "version", "confirm"] },
    async handler(input) {
      requireConfirm(input, "ainra_renew");
      if (isUrl(TARGET)) {
        // ADR-017 reissue over the registrar's public door — fresh window, prev_leaf continuity, new status bit.
        const out = await postJson("/renew", { sub: input.sub, new_version: input.version, now: Math.floor(Date.now() / 1000) }, "renew");
        return { renewed: input.sub, new_generation: out.sub ?? out.record?.sub ?? input.sub.replace(/@.*$/, "@" + input.version), via: TARGET };
      }
      const out = cli(["renew", TARGET, input.sub, "--version", input.version]).trim();
      return { renewed: input.sub, detail: out };
    },
  },
  {
    name: "ainra_revoke",
    title: "Revoke a passport (DESTRUCTIVE — writes to a registrar you control)",
    description: "Set a lineage's revocation bit; it fails closed everywhere within the freshness window. DESTRUCTIVE and requires `confirm: true`.",
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: true },
    inputSchema: { type: "object", properties: { sub: { type: "string" }, confirm: { type: "boolean", description: "Must be true — this revokes a live credential." } }, required: ["sub", "confirm"] },
    async handler(input) {
      requireConfirm(input, "ainra_revoke");
      if (isUrl(TARGET)) {
        await postJson("/revoke", { sub: input.sub, now: Math.floor(Date.now() / 1000) }, "revoke");
        return { revoked: input.sub, via: TARGET, note: "fails closed everywhere within the freshness window" };
      }
      const out = cli(["revoke", TARGET, input.sub]).trim();
      return { revoked: input.sub, detail: out.split("\n")[0] };
    },
  },
];

export const TOOL_BY_NAME = Object.fromEntries(TOOLS.map((t) => [t.name, t]));
export const TARGET_INFO = { target: TARGET, mode: isUrl(TARGET) ? "network" : "local-dir" };
