// SPDX-License-Identifier: Apache-2.0 OR MIT
// M18 — "Get your agent an AINRA passport." A real, three-step issuance flow against a registrar's public door on a
// TEST-ROOT: NAME your agent → GET the passport (minted + logged, with real crypto) → USE it (verify locally, carry
// it, or revoke it). If no registrar is reachable (a public static deploy), the flow degrades to an honest note.
import {
  conformance, verdictEvent, serializeVerdictEvent, Verifier, linkFromIndex, jwkThumbprintEd25519, linkPopSigningBytes,
} from "../vendor/ainra-sdk.js";
const { runVector } = conformance;
import { fetchT, why } from "./net.mjs";
// The registrar's whole accreditation, as the directory states it: both keys, and the distrust cutoff and the leaf
// from which delegation chains are bound (D-113) when present. Without the last, a bound chain is not checked.
const anchorOf = (a) => ({ issuer_key: a.issuer_key, log_root_key: a.log_root_key, ...(a.distrust_from_leaf != null ? { distrust_from_leaf: a.distrust_from_leaf } : {}), ...(a.distrust_root ? { distrust_root: a.distrust_root } : {}), ...(a.chains_bound_from_leaf != null ? { chains_bound_from_leaf: a.chains_bound_from_leaf } : {}) });

const qs = new URLSearchParams(location.search);
const meta = (n) => document.querySelector(`meta[name="${n}"]`)?.content?.trim();
const onLocal = /^(localhost|127\.|0\.0\.0\.0|\[::1\])/.test(location.hostname);
const REG = (qs.get("reg") || meta("ainra-registrar") || (onLocal ? "http://127.0.0.1:4907" : "")).replace(/\/$/, "");
const REGID = qs.get("regid") || "registrar-07";
const CONTRACT = (qs.get("net") || meta("ainra-contract") || (onLocal ? "http://127.0.0.1:8091" : "")).replace(/\/$/, "");
const EXPLORER = (qs.get("scan") || (onLocal ? "http://127.0.0.1:8090" : "")).replace(/\/$/, "");
// The clock is the network's own, stated in its record (index.json): `"clock": "wall"` is a network that keeps real
// time; no such field is the pinned one. Pinned: every request names the fixed instant below and every verdict is dated
// by it, as this page always did. Real time: no instant is named (the registrar answers and signs at its own clock, and
// refuses a write dated April 2026), and a verdict is dated by the bundle it is about.
const PINNED_NOW = 1776729600; // the pinned network's verification time (nbf + 10d)
let WALL = false;              // set once, at boot, from the record
const nowQ = (lead) => (WALL ? "" : `${lead}now=${PINNED_NOW}`);
const stamped = (body) => (WALL ? body : { ...body, now: PINNED_NOW });
const timeOf = (signedAt) => (WALL ? (Number.isInteger(signedAt) ? signedAt : Math.floor(Date.now() / 1000)) : PINNED_NOW);

const $ = (s) => document.querySelector(s);
// §16 — report failure inline, in the page's own voice, instead of a blocking OS dialog
function fail(msg) {
  let el = $("#g-err");
  if (!el) { el = document.createElement("p"); el.id = "g-err"; el.className = "g-err";
    el.setAttribute("role", "alert");
    el.style.cssText = "margin-top:12px;font-family:var(--mono);font-size:11.5px;color:var(--amber);line-height:1.5";
    ($("#g-flow") || $("#get") || document.body).appendChild(el); }
  el.textContent = String(msg);
  clearTimeout(fail._t); fail._t = setTimeout(() => { el.textContent = ""; }, 6000);
}
let rec = null, anchors = null;

const clean = (s, d) => { const c = [...(s || "")].filter((ch) => /[a-z0-9-]/i.test(ch)).join("").toLowerCase().replace(/^-+|-+$/g, "").slice(0, 24); return c || d; };
const preview = () => { const sub = `ainra:${REGID}:${clean($("#g-op").value, "specimen")}:${clean($("#g-lin").value, "demo")}@1.0.x`; $("#g-preview").textContent = sub; };
const step = (n) => { document.querySelectorAll("[data-step]").forEach((s) => (s.hidden = +s.dataset.step !== n)); document.querySelectorAll(".g-dot").forEach((d) => (d.dataset.on = +d.dataset.i <= n ? "1" : "0")); };

async function boot() {
  if (!$("#get")) return;
  // No registrar configured — the ordinary case on a static host. This is architecture, not a missing feature:
  // issuance happens at a registrar, never at the root, so a published site has nothing to issue with. Say that
  // plainly, and point at what DOES work on a published site: checking the record, the replayed switch-off, the
  // reference to run at home, and a demo.
  if (!REG) return unavailable(
    "<b>To issue a passport you need a registrar, and our test registrar isn’t open to the public internet yet.</b> You can " +
    "still <a href=\"#browse\">check any passport in the record above</a> on your own machine or " +
    "<a href=\"world.html\">watch a replay of a real switch-off</a>. You can also <a href=\"docs.html#install\">get the " +
    "code</a> and issue one on your own machine. If you’d like to see it live, <a href=\"request-demo.html\">ask us for a " +
    "demo</a>. If you run a registrar, add <code>?reg=&lt;url&gt;</code> to the address of this page.");
  // A registrar is CONFIGURED, so the flow below is the right thing to show — but it is not usable until the probe
  // comes back and the handlers are attached. An enabled button with no listener is a lie the page tells for as long
  // as the probe takes, so it stays disabled and says what it is doing.
  const mintBtn = $("#g-mint");
  if (mintBtn) { mintBtn.disabled = true; mintBtn.textContent = "Checking the registrar…"; }
  const ready = () => { if (mintBtn) { mintBtn.disabled = false; mintBtn.textContent = "Mint my passport →"; } };
  let health;
  try { health = await (await fetchT(REG + "/health", { cache: "no-store" })).json(); }
  catch (e) { return unavailable(`We can’t reach the registrar: ${why(e, `<code>${REG}</code>`)}. Run <code>make stage-all</code>, or check the address you gave in <code>?reg=</code>.`); }
  if (!health?.ok) return unavailable("The registrar answered, but it isn’t ready yet.");
  try { const a = await (await fetchT(REG + "/accreditation")).json(); anchors = { [REGID]: anchorOf(a) }; } catch (e) { return unavailable(`We couldn’t read the registrar’s accreditation: ${why(e, `<code>${REG}</code>`)}.`); }
  let netRoot = health.root || "test-root";
  if (CONTRACT) { try { const ix = await (await fetchT(CONTRACT + "/index.json", { cache: "no-store" })).json(); netRoot = ix.root || netRoot; WALL = ix.clock === "wall"; } catch {} }
  $("#g-badge").textContent = (health.network || "staging").toUpperCase() + " · " + netRoot.toUpperCase();
  $("#g-op").addEventListener("input", preview); $("#g-lin").addEventListener("input", preview); preview();
  $("#g-mint").addEventListener("click", mint);
  ready(); // handlers attached — only now is the button honest
  $("#g-verify").addEventListener("click", verify);
  $("#g-download").addEventListener("click", download);
  $("#g-revoke").addEventListener("click", revoke);
  $("#g-link")?.addEventListener("click", linkKey);
  $("#g-lrevoke")?.addEventListener("click", revokeLink);
  $("#g-again").addEventListener("click", () => { rec = null; linked = null; resetLink(); step(1); $("#g-verdict").textContent = "…"; $("#g-verdict").className = "g-verdict pend"; });
  $("#g-copyprompt")?.addEventListener("click", () => { const p = $("#g-prompt"); navigator.clipboard?.writeText(p.textContent).then(() => { $("#g-copyprompt").textContent = "COPIED"; setTimeout(() => ($("#g-copyprompt").textContent = "COPY"), 1400); }, () => {}); });
  step(1);
}

async function mint() {
  $("#g-mint").disabled = true; $("#g-mint").textContent = "Minting…";
  try {
    rec = await (await fetchT(REG + "/demo/issue", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ operator: $("#g-op").value, lineage: $("#g-lin").value }) })).json();
    if (!rec.sub) throw new Error(rec.error || "issue failed");
    renderCard(rec);
    step(2);
  } catch (e) { fail("Could not mint: " + e.message); }
  finally { $("#g-mint").disabled = false; $("#g-mint").textContent = "Mint my passport →"; }
}

function renderCard(r) {
  const did = "did:ainra:" + r.sub.replace(/^ainra:/, "").replace(/@.*$/, "");
  $("#c-name").textContent = r.sub;
  $("#c-number").textContent = did;
  $("#c-op").textContent = r.operator;
  $("#c-lineage").textContent = r.lineage + " @ " + r.version;
  $("#c-tier").textContent = r.tier + ", SPECIMEN";
  $("#c-auth").textContent = r.auth_class + ", ORG-DELEGATED";
  $("#c-height").textContent = "in the log at checkpoint height " + r.checkpoint_size;
  $("#c-key").textContent = "ED25519 + ML-DSA-65";
  { const a = $("#c-scan"); if (a) { a.href = "#browse"; a.hidden = false; } } // browse the record: the section below on this same page
  // fill the self-onboard prompt with the real name
  const p = $("#g-prompt"); if (p) p.textContent = `Verify the AINRA passport ${r.sub} locally with @ainra/sdk against ${REG}. Fetch its presentation from ${REG}/present?sub=${encodeURIComponent(r.sub)} and confirm the verdict-event. This is a staging TEST-ROOT specimen.`;
}

async function verify() {
  step(3);
  const v = $("#g-verdict"); v.textContent = "…"; v.className = "g-verdict pend";
  try {
    const pres = await (await fetchT(`${REG}/present?sub=${encodeURIComponent(rec.sub)}${nowQ("&")}`)).json();
    const r = runVector({ name: rec.sub, expect: {}, anchors, presentation: pres });
    const ev = serializeVerdictEvent(verdictEvent(pres, r, timeOf(pres.now)));
    const ok = r.verdict === "valid";
    v.textContent = ok ? "VALID" : "INVALID: " + (r.reason || ""); v.className = "g-verdict " + (ok ? "ok" : "no");
    $("#g-event").textContent = ev;
  } catch (e) { v.textContent = "ERROR"; v.className = "g-verdict no"; $("#g-event").textContent = e.message; }
}

async function download() {
  const b = $("#g-download"); if (b) { b.disabled = true; b.dataset.t = b.textContent; b.textContent = "Preparing…"; }
  try { return await _download(); } finally { if (b) { b.disabled = false; b.textContent = b.dataset.t; } }
}
async function _download() {
  try {
    const pres = await (await fetchT(`${REG}/present?sub=${encodeURIComponent(rec.sub)}${nowQ("&")}`)).json();
    const bundle = { name: rec.sub, anchors, presentation: pres, note: "AINRA passport bundle (STAGING · TEST-ROOT specimen). Replay it with runVector from @ainra/sdk/conformance." };
    const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: "application/json" });
    const a = document.createElement("a"); a.href = URL.createObjectURL(blob); a.download = rec.sub.replace(/[:@]/g, "_") + ".passport.json"; a.click();
  } catch (e) { fail("Download failed: " + e.message); }
}

async function revoke() {
  const v = $("#g-verdict"); if (v) { v.textContent = "…"; v.className = "g-verdict pend"; }
  return _revoke();
}
async function _revoke() {
  if (!confirm("Revoke this specimen? The next check will refuse it.")) return;
  try {
    const rv = await (await fetchT(REG + "/demo/revoke", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(stamped({ sub: rec.sub })) })).json();
    if (rv.revoked !== rec.sub) throw new Error(rv.error || "revoke failed");
    await verify(); // re-verify → INVALID·revoked
  } catch (e) { fail("Revoke failed: " + e.message); }
}

// ── Link (D-078): a key the agent already has, attributed to this passport ──────────────────────────────────────
// The browser holds the key; the registrar never sees the secret. The verdict is the SDK's own link verifier, over the
// registrar's whole link index and its signed status list, against the published directory — nothing is taken on
// the registrar's word. The public door links keys only to demo specimens like this one.
let linked = null; // { key: CryptoKeyPair, pub: Uint8Array, tp }
const b64u = (u) => btoa(String.fromCharCode(...u)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
function resetLink() {
  const v = $("#g-lverdict"); if (v) { v.textContent = "…"; v.className = "g-verdict pend"; }
  const e = $("#g-levent"); if (e) e.textContent = "Press “Link a new key” first.";
  const r = $("#g-lrevoke"); if (r) r.hidden = true;
}
async function linkVerifier() {
  if (!CONTRACT) throw new Error("there is no published directory to check against, so pass ?net=<url>");
  const [directory, roots] = await Promise.all([
    fetchT(CONTRACT + "/directory.json", { cache: "no-store" }).then((r) => r.json()),
    fetchT(CONTRACT + "/roots.json", { cache: "no-store" }).then((r) => r.json()),
  ]);
  const v = Verifier.fromDirectoryB64(directory, roots.root_ed25519, roots.root_slh, "F3");
  if (!v) throw new Error("the published directory does not verify against its roots");
  return v;
}
async function checkLink() {
  const v = $("#g-lverdict"), e = $("#g-levent");
  v.textContent = "…"; v.className = "g-verdict pend";
  const [index, publication, verifier] = await Promise.all([
    fetchT(`${REG}/links${nowQ("?")}`, { cache: "no-store" }).then((r) => r.json()),
    fetchT(`${REG}/status-list${nowQ("?")}`, { cache: "no-store" }).then((r) => r.json()),
    linkVerifier(),
  ]);
  const link = linkFromIndex(index, publication, linked.tp);
  if (!link) { v.textContent = "NOT LINKED"; v.className = "g-verdict no"; e.textContent = "the key is not in the registrar's link index"; return; }
  const r = verifier.verifyLink(link, linked.pub, timeOf(publication.issued_at));
  const ok = r.verdict === "valid";
  v.textContent = ok ? "VALID" : "INVALID: " + (r.reason || ""); v.className = "g-verdict " + (ok ? "ok" : "no");
  e.textContent = JSON.stringify(ok ? { status: "valid", key: linked.tp, operator: r.operator, passport: r.passport } : { status: "invalid", reason: r.reason, key: linked.tp }, null, 2);
}
async function linkKey() {
  const b = $("#g-link"); b.disabled = true; b.textContent = "Linking…";
  try {
    let key;
    try { key = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]); }
    catch { throw new Error("this browser can’t make Ed25519 keys (WebCrypto), please use a newer one"); }
    const pub = new Uint8Array(await crypto.subtle.exportKey("raw", key.publicKey));
    const tp = jwkThumbprintEd25519(pub);
    const consent = linkPopSigningBytes(REGID, rec.sub, tp, rec.nbf);
    const pop = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, key.privateKey, consent));
    const res = await (await fetchT(REG + "/demo/link", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ passport: rec.sub, key: b64u(pub), pop: b64u(pop), nbf: rec.nbf, exp: rec.exp }) })).json();
    if (res.thumbprint !== tp) throw new Error(res.error || "link failed");
    linked = { key, pub, tp };
    await checkLink();
    $("#g-lrevoke").hidden = false;
  } catch (e) { fail("Could not link: " + e.message); }
  finally { b.disabled = false; b.textContent = linked ? "Link another key" : "Link a new key"; }
}
async function revokeLink() {
  if (!linked) return;
  try {
    const rv = await (await fetchT(REG + "/demo/link/revoke", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify(stamped({ thumbprint: linked.tp, kind: "link" })) })).json();
    if (rv.kind !== "link") throw new Error(rv.error || "revoke failed");
    $("#g-lrevoke").hidden = true;
    await checkLink(); // → INVALID · revoked: the same key, the same index, one status bit
  } catch (e) { fail("Revoke failed: " + e.message); }
}

function unavailable(html) { const u = $("#g-unavailable"); if (u) { u.innerHTML = html; u.hidden = false; } const f = $("#g-flow"); if (f) f.hidden = true; }

boot();
