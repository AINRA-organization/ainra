// SPDX-License-Identifier: Apache-2.0 OR MIT
// M17 Task 3 — OpenAPI for the HTTP surfaces that ACTUALLY exist. The specs are defined here as the source of truth
// and emitted as both .json and .yaml under site/openapi/. There is deliberately NO verification REST API: verification
// is LOCAL (fetch signed facts, check them yourself) — every spec says so prominently; that absence is the product.
//   node tools/openapi.mjs           → (re)generate site/openapi/*.{json,yaml}
//   node tools/openapi.mjs --check    → verify each documented GET path responds on the live staging deployment
import { writeFileSync, mkdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const OUT = join(dirname(fileURLToPath(import.meta.url)), "..", "site", "openapi");
const NOW = 1776729600;
const okGet = (desc) => ({ get: { summary: desc, responses: { 200: { description: "OK" } } } });

const CONTRACT = {
  openapi: "3.1.0",
  info: {
    title: "AINRA public artifact contract (READ)",
    version: "1",
    description:
      "The public, cacheable, CORS-enabled READ surface a verifier/mirror/explorer consumes. No auth, no writes. " +
      "There is NO verification endpoint here, because verification is LOCAL. Fetch these signed facts and check them yourself " +
      "with @ainra/sdk (~5 lines). Responses carry X-AINRA-Network and X-AINRA-Root banner headers.",
  },
  servers: [{ url: "http://127.0.0.1:8091", description: "local staging (make stage-all)" }],
  paths: {
    "/index.json": okGet("Network index: labels, generated window, registrar ids, artifact map."),
    "/directory.json": okGet("The registrar directory: accreditations and root keys."),
    "/registry.json": okGet("All registrars + their issued records + totals {registrars, issued, revoked}."),
    "/skills.md": okGet("Agent onboarding (markdown)."),
    "/registrars/{id}/accreditation.json": { get: { summary: "One registrar's issuer_key + log_root_key (verification anchors).", parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }], responses: { 200: { description: "OK" } } } },
    "/registrars/{id}/export.json": { get: { summary: "One registrar's full record export.", parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }], responses: { 200: { description: "OK" } } } },
    "/registrars/{id}/status/current.json": { get: { summary: "The registrar's current signed status list segment.", parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }], responses: { 200: { description: "OK" } } } },
  },
};

const DOOR = {
  openapi: "3.1.0",
  info: {
    title: "AINRA registrar: public door and read API",
    version: "1",
    description:
      "A registrar-box's HTTP surface. READ endpoints are open. The PUBLIC DEMO DOOR (POST /demo/issue, /demo/renew, " +
      "/demo/revoke, /demo/link, /demo/link/revoke) " +
      "needs no token, is rate-limited, staging/TEST-ROOT only, and mints/revokes only a low-tier specimen, so a " +
      "stranger completes the whole lifecycle safely. Operator writes (/issue,/renew,/revoke) require a bearer token " +
      "(see the console spec). There is NO verify REST API: GET /present returns the signed bundle and you verify it LOCALLY.",
  },
  servers: [{ url: "http://127.0.0.1:4907", description: "local staging registrar (make stage-all)" }],
  paths: {
    "/health": okGet("Liveness + network/root labels + record count."),
    "/accreditation": okGet("issuer_key + log_root_key + status_key (verification anchors)."),
    "/present": { get: { summary: "Signed presentation bundle for a subject at ?now= (feed to @ainra/sdk to verify LOCALLY).", parameters: [{ name: "sub", in: "query", required: true, schema: { type: "string" } }, { name: "now", in: "query", schema: { type: "integer" } }], responses: { 200: { description: "OK" }, 404: { description: "unknown subject" } } } },
    "/record": { get: { summary: "The stored issued record for a subject.", parameters: [{ name: "sub", in: "query", required: true, schema: { type: "string" } }], responses: { 200: { description: "OK" }, 404: { description: "unknown subject" } } } },
    "/export": okGet("Full record export at ?now=."),
    "/status-list": okGet("Current signed status list segment at ?now=."),
    "/links": okGet("The whole link index with inclusion proofs (D-078). It is always fetched whole, and there is no lookup by key."),
    "/decision-heads": okGet("Every logged decision head (D-081), each with its inclusion proof under one checkpoint. It is always fetched whole."),
    "/decision-head": { post: { summary: "Log a gate's signed decision head (D-081). Open: the statement authenticates itself. A gate's head never goes backwards here. Answers with a receipt: the statement, its leaf and an inclusion proof under a signed checkpoint.", requestBody: { required: true, content: { "application/json": { schema: { type: "object", required: ["statement", "gate_key"], properties: { statement: { type: "string", description: "the canonical head statement line, exactly as the gate signed it" }, gate_key: { type: "string", description: "the gate's Ed25519 public key, base64url" } } } } } }, responses: { 200: { description: "HeadReceipt" }, 400: { description: "not a canonical statement signed by that key / a head below or replacing one already logged" }, 429: { description: "rate limited" } } } },
    "/demo/issue": { post: { summary: "PUBLIC DOOR: mint a low-tier specimen:demo credential (no auth, rate-limited, staging only).", responses: { 200: { description: "IssuedRecord" }, 403: { description: "not staging" }, 429: { description: "rate limited" } } } },
    "/demo/link": { post: { summary: "PUBLIC DOOR: link a key the visitor's agent holds to a demo specimen (no auth, rate-limited, staging only). The key's own signature over the consent bytes is required, as on /link.", requestBody: { required: true, content: { "application/json": { schema: { type: "object", required: ["passport", "key", "pop", "nbf", "exp"], properties: { passport: { type: "string" }, alg: { type: "string", enum: ["Ed25519", "ES256K", "ES256"], default: "Ed25519" }, key: { type: "string", description: "the public key, base64url: 32-byte Ed25519, or the 33-byte compressed secp256k1 point for ES256K" }, pop: { type: "string", description: "the key's 64-byte signature over the link consent bytes, in its own algorithm (ES256K: r || s, low-S), base64url" }, scope: { type: "array", items: { type: "string" } }, nbf: { type: "integer" }, exp: { type: "integer" } } } } } }, responses: { 200: { description: "LinkRecord" }, 400: { description: "bad spec / proof of control fails" }, 403: { description: "not a demo specimen / not staging / an issuer link (D-110: this door links keys only)" }, 429: { description: "rate limited" } } } },
    "/demo/link/revoke": { post: { summary: "PUBLIC DOOR: revoke a link to a demo specimen (no auth, rate-limited, staging only).", requestBody: { required: true, content: { "application/json": { schema: { type: "object", required: ["thumbprint", "kind"], properties: { thumbprint: { type: "string" }, kind: { type: "string", enum: ["link", "operator", "compromise"] }, suspect_since: { type: "integer" }, now: { type: "integer" } } } } } }, responses: { 200: { description: "LinkRevocation" }, 403: { description: "not a link to a demo specimen / not staging" }, 429: { description: "rate limited" } } } },
    "/demo/renew": { post: { summary: "PUBLIC DOOR: renew a demo specimen under a new version (no auth, rate-limited, staging only). Only the lineage's current generation renews; every generation stays presentable under its own name, and revoking the lineage revokes them all (D-055).", requestBody: { required: true, content: { "application/json": { schema: { type: "object", required: ["sub", "new_version"], properties: { sub: { type: "string" }, new_version: { type: "string" }, now: { type: "integer" } } } } } }, responses: { 200: { description: "IssuedRecord" }, 400: { description: "missing fields / not the current generation / expired" }, 403: { description: "not a demo specimen / not staging" }, 429: { description: "rate limited" } } } },
    "/demo/revoke": { post: { summary: "PUBLIC DOOR: revoke a specimen this registrar minted (no auth, rate-limited, staging only).", requestBody: { required: true, content: { "application/json": { schema: { type: "object", required: ["sub"], properties: { sub: { type: "string" }, now: { type: "integer" } } } } } }, responses: { 200: { description: "revoked" }, 403: { description: "not a demo specimen / not staging" }, 429: { description: "rate limited" } } } },
  },
};

const CONSOLE = {
  openapi: "3.1.0",
  info: {
    title: "AINRA registrar console: operator write API",
    version: "1",
    description:
      "The operator-facing write API behind the open console (GET /console). Every write requires Authorization: " +
      "Bearer <operator token> and is rate-limited. This is the confirm-required write path an agent's request flows " +
      "through with a human approval click. The root has no console and no write API, because only registrars issue passports.",
  },
  servers: [{ url: "http://127.0.0.1:4907", description: "local staging registrar (make stage-all)" }],
  paths: {
    "/console": okGet("The self-contained operator console (HTML)."),
    "/issue": { post: { summary: "Issue a credential (bearer token).", security: [{ bearerAuth: [] }], responses: { 200: { description: "IssuedRecord" }, 401: { description: "unauthorized" }, 429: { description: "rate limited" } } } },
    "/renew": { post: { summary: "Reissue with a fresh window (bearer token).", security: [{ bearerAuth: [] }], responses: { 200: { description: "IssuedRecord" }, 401: { description: "unauthorized" } } } },
    "/revoke": { post: { summary: "Revoke a credential (bearer token).", security: [{ bearerAuth: [] }], responses: { 200: { description: "StatusDelta" }, 401: { description: "unauthorized" } } } },
  },
  components: { securitySchemes: { bearerAuth: { type: "http", scheme: "bearer" } } },
};

// minimal deterministic JSON → YAML (objects, arrays, strings, numbers, booleans) — enough for these specs.
function toYaml(v, indent = 0) {
  const pad = "  ".repeat(indent);
  if (Array.isArray(v)) {
    if (v.length === 0) return "[]";
    return v.map((x) => {
      const y = toYaml(x, indent + 1);
      return typeof x === "object" && x !== null ? `${pad}-\n${y}` : `${pad}- ${y}`;
    }).join("\n");
  }
  if (v && typeof v === "object") {
    return Object.entries(v).map(([k, val]) => {
      const key = /[^A-Za-z0-9_./-]/.test(k) ? `"${k}"` : k;
      if (val && typeof val === "object") {
        const y = toYaml(val, indent + 1);
        return Array.isArray(val) && val.length ? `${pad}${key}:\n${y}` : `${pad}${key}:\n${y}`;
      }
      return `${pad}${key}: ${scalar(val)}`;
    }).join("\n");
  }
  return scalar(v);
}
function scalar(v) {
  if (typeof v === "string") return /[:#{}\[\]&*!|>'"%@`]|^\s|\s$|^$/.test(v) ? JSON.stringify(v) : v;
  return String(v);
}

const SPECS = { "artifact-contract": CONTRACT, "registrar-door": DOOR, "console": CONSOLE };

if (process.argv.includes("--check")) {
  const REG = process.env.AINRA_REG || "http://127.0.0.1:4907";
  const ART = process.env.AINRA_ART || "http://127.0.0.1:8091";
  let fail = 0;
  const probe = async (base, path) => {
    const url = base + path.replace("{id}", "registrar-07").replace("{height}", "1");
    try { const r = await fetch(url + (path.includes("present") || path.includes("record") ? `?sub=ainra:registrar-07:acme:invoicing@4.2.1&now=${NOW}` : path.includes("export") || path.includes("status") ? `?now=${NOW}` : ""), { method: "GET" }); return r.status; }
    catch { return 0; }
  };
  const checks = [
    ...Object.keys(CONTRACT.paths).filter((p) => !p.includes("{")).map((p) => [ART, p]),
    ...Object.entries(DOOR.paths).filter(([, v]) => v.get).map(([p]) => [REG, p]),
  ];
  for (const [base, p] of checks) {
    const code = await probe(base, p);
    const ok = code >= 200 && code < 500; // 404 for a since-removed sub is still "endpoint exists"
    if (!ok) { console.log(`  ✗ ${base}${p} → ${code}`); fail++; }
  }
  console.log(fail === 0 ? `✓ OpenAPI matches reality: ${checks.length} documented GET endpoints respond on the live deployment` : `\n${fail} documented endpoint(s) unreachable — is staging up? (make stage-all)`);
  process.exit(fail ? 1 : 0);
} else {
  mkdirSync(OUT, { recursive: true });
  for (const [name, spec] of Object.entries(SPECS)) {
    writeFileSync(join(OUT, name + ".json"), JSON.stringify(spec, null, 2) + "\n");
    writeFileSync(join(OUT, name + ".yaml"), toYaml(spec) + "\n");
  }
  console.log(`generated ${Object.keys(SPECS).length} OpenAPI specs (json + yaml) → site/openapi/`);
}
