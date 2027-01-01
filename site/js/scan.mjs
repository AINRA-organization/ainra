// SPDX-License-Identifier: Apache-2.0 OR MIT
// AINRAscan — browse the live AINRA record in your browser. Reads the public artifact contract (registry + the
// genesis directory + roots), lists every passport, and verifies any of them locally with the real SDK: VALID /
// INVALID + the one verdict-event. Works whenever a contract is reachable; degrades to an honest note otherwise.
// Everything is client-side against the same read contract mirrors use (CORS from M14). Zero telemetry.
import { conformance, verdictEvent, serializeVerdictEvent, verifyDirectory } from "../vendor/ainra-sdk.js";
const { runVector } = conformance;
import { fetchT, why, sharedJSON } from "./net.mjs";
import { at, nowSeconds, recordDay, todayWords } from "./check-day.mjs";

const qs = new URLSearchParams(location.search);
const meta = (n) => document.querySelector(`meta[name="${n}"]`)?.content?.trim();
const onLocal = /^(localhost|127\.|0\.0\.0\.0|\[::1\])/.test(location.hostname);
const CONTRACT = (qs.get("net") || meta("ainra-contract") || (onLocal ? "http://127.0.0.1:8091" : "")).replace(/\/$/, "");

const $ = (s) => document.querySelector(s);
const enc = (u) => btoa(String.fromCharCode(...u)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const dec = (s) => { s = s.replace(/-/g, "+").replace(/_/g, "/"); while (s.length % 4) s += "="; const b = atob(s); const u = new Uint8Array(b.length); for (let i = 0; i < b.length; i++) u[i] = b.charCodeAt(i); return u; };
let REG = null, NOW = 0, ROWS = [];   // NOW: the time the record was made
// Reasons a passport of the record can be refused for by today's clock, other than an old list.
const MEANS = { revoked: "its registrar has revoked it", expired: "the passport has expired", chain_expired: "authority was passed on for longer than its giver had it", not_yet_valid: "the passport isn’t valid yet" };
// The registrar's whole accreditation, as the directory states it: both keys, and the distrust cutoff and the leaf
// from which delegation chains are bound (D-113) when present. Without the last, a bound chain is not checked.
const anchorOf = (a) => ({ issuer_key: a.issuer_key, log_root_key: a.log_root_key, ...(a.distrust_from_leaf != null ? { distrust_from_leaf: a.distrust_from_leaf } : {}), ...(a.distrust_root ? { distrust_root: a.distrust_root } : {}), ...(a.chains_bound_from_leaf != null ? { chains_bound_from_leaf: a.chains_bound_from_leaf } : {}) });

function toWire(rec, R) {
  return { name: rec.sub, expect: {},
    anchors: { [R.registrar]: anchorOf(R.accreditation) },
    presentation: {
      claims: enc(new TextEncoder().encode(rec.claims)),
      issuer_sig: { ed25519: rec.issuer_sig_ed25519, mldsa65: rec.issuer_sig_mldsa65 },
      now: NOW, chain_keys: rec.chain_keys, hop_proofs: rec.hop_proofs,
      status_list: R.status_list.status_list_b64, status_len: R.status_list.bit_len, status_issued_at: R.status_list.issued_at,
      freshness: "F3", checkpoint: { origin: rec.log_origin, size: rec.checkpoint_size, root: rec.checkpoint_root },
      checkpoint_sig: rec.checkpoint_sig, leaf_index: rec.leaf_index, inclusion_proof: rec.inclusion_proof,
      mandate_revocations: [], revoked_delegates: [],
      ...(rec.chain_parties?.length ? { chain_parties: rec.chain_parties } : {}),   // each delegator's own passport, for a bound chain
    } };
}

async function boot() {
  if (!$("#scan")) return;
  if (!CONTRACT) return down("This part reads a running AINRA network. Start one with <code>make stage-all</code> and reload, or pass <code>?net=&lt;contract-url&gt;</code>.");
  let res;
  try { res = await sharedJSON(CONTRACT + "/registry.json"); REG = res.json; }   // shared with the page's other readers
  catch (e) { return down(`We can’t read the record: ${why(e, `<code>${CONTRACT}</code>`)}. Run <code>make stage-all</code>, or check the address you gave in <code>?net=</code>.`); }
  // Each passport of the record is verified at the record's own time, on either clock: a pinned record's fixed
  // instant, or the moment a network that keeps real time published this record (it states `"clock": "wall"`). The
  // status lists in the record were signed for that time, so it is the one time at which the record can be read whole.
  NOW = REG.generated_window?.verified_at ?? 0;
  const root = (res.headers.get("X-AINRA-Root") || "test-root");

  // Which record is this, and when was it taken? A remote origin is a network answering right now; a same-origin
  // path is the copy shipped with the site, and its date comes from published.json — stamped by `make site-net` at
  // the moment of copying. On a pinned record NOT from generated_window.verified_at, which is then the pinned
  // verification instant and the same number however old or new the copy is: no stamp ⇒ no date claimed. A record that
  // states the wall clock was published at its verified_at, so an unstamped copy of one is dated from that.
  {
    const el = $("#s-when");
    if (el) {
      if (/^https?:/i.test(CONTRACT)) {
        el.innerHTML = "<b>Live.</b> This network is answering right now.";
        el.hidden = false;
      } else {
        let iso = null;
        try { iso = (await sharedJSON(CONTRACT + "/published.json")).json?.published_at_iso || null; }
        catch { /* an unstamped copy */ }
        if (!iso && REG.clock === "wall" && NOW > 0) iso = new Date(NOW * 1000).toISOString();
        if (iso) {
          const days = Math.max(0, Math.round((Date.now() - Date.parse(iso)) / 86400000));
          el.innerHTML = `This record was taken from the network on ${iso.slice(0, 10)}` +
            (days > 0 ? ` (${days} day${days === 1 ? "" : "s"} ago)` : " (today)");
          el.hidden = false;
        } // else: a pinned, unstamped copy: say nothing rather than infer a date
      }
    }
  }

  $("#s-root").textContent = root.split(":")[0].toUpperCase(); // the TYPE (GENESIS / TEST-ROOT); the full fingerprint is in the note below
  $("#s-regs").textContent = REG.totals?.registrars ?? "?";
  $("#s-issued").textContent = REG.totals?.issued ?? "?";
  $("#s-revoked").textContent = REG.totals?.revoked ?? "?";
  let h = 0; for (const R of REG.registrars || []) for (const e of R.records || []) { const c = e.record?.checkpoint_size || 0; if (c > h) h = c; }
  $("#s-height").textContent = h || "?";

  // root-dark chain: is the published directory dual-root-signed by the published root?
  try {
    const DIR = await (await fetchT(CONTRACT + "/directory.json")).json();
    const ROOTS = await (await fetchT(CONTRACT + "/roots.json")).json();
    if (DIR && ROOTS?.root_ed25519) {
      const acc = verifyDirectory(DIR, dec(ROOTS.root_ed25519), dec(ROOTS.root_slh));
      const rd = $("#s-rootdark"); rd.hidden = false;
      rd.innerHTML = acc ? `✓ The directory carries both signatures of the root <b>${root}</b>, and every record below leads back to it.`
                         : `The published directory does not verify against the published root.`;
      rd.className = "s-rootdark " + (acc ? "ok" : "no");
    }
  } catch {}

  for (const R of REG.registrars || []) for (const e of R.records || []) ROWS.push({ rec: e.record, R });

  // Suite mix — honest, straight from the live records: a hybrid credential carries the ML-DSA-65 half, a legacy one
  // does not. During a suite migration this shows both; a legacy credential fails closed by default (see the drill).
  const hy = ROWS.filter((r) => r.rec.issuer_sig_mldsa65).length, lg = ROWS.length - hy;
  const su = $("#s-suite");
  if (su && ROWS.length) {
    su.hidden = false; su.className = "s-rootdark " + (lg ? "" : "ok");
    su.innerHTML = lg
      ? `<b>${hy}</b> of these passports have both signatures (Ed25519 and ML-DSA-65). <b>${lg}</b> older ones have only Ed25519, and by default a verifier refuses them.`
      : `Every passport here is signed twice, with <b>Ed25519 and ML-DSA-65</b> (post-quantum).`;
  }
  // Witness diversity — self-declared, from live data: how many independent operators (and regions) cosign the log.
  // A checkpoint is certified only when a relying-party quorum of these witnesses agrees; a fork needs the quorum to
  // collude. The metadata is the operators' own claim (verified by no one); the count and keys are the live facts.
  const W = REG.witnesses || [];
  const wel = $("#s-witnesses");
  if (wel && W.length) {
    const regions = [...new Set(W.map((w) => (w.region || "").trim()).filter(Boolean))];
    wel.hidden = false; wel.className = "s-rootdark";
    // one wording site-wide: independent witnesses are counted apart from the network operator's own (which catches a
    // fork today but is not independent), so this line and the "WITNESSES 0" lines never read as two different numbers
    const own = W.filter((w) => /\bAINRA\b/i.test(w.operator || "")).length, indep = W.length - own;
    wel.innerHTML = `Independent witnesses: <b>${indep}</b>` + (own ? `, and ${own} that the network’s own operator runs` : "") +
      (regions.length ? `. They give their place as ${regions.map((r) => `<em>${r}</em>`).join(", ")}` : "") +
      `. This is what the witnesses say about themselves, and nobody has checked it.`;
  }

  render(ROWS);
  $("#s-search").addEventListener("input", () => {
    const q = $("#s-search").value.toLowerCase();
    render(ROWS.filter((r) => r.rec.sub.toLowerCase().includes(q) || (r.rec.operator || "").toLowerCase().includes(q) || r.rec.tier.toLowerCase().includes(q)), !!q);
  });
}

// the list shows its first rows and offers the rest: all 80 passports took six thousand pixels and buried "Get a
// passport" nine screens down. A search always shows every match; the totals above count every passport.
const FIRST = 10;
let showAll = false;

function render(rows, searching = false) {
  const t = $("#s-rows"); t.innerHTML = "";
  if (!rows.length) { t.innerHTML = `<div class="s-empty">No passports match.</div>`; return; }
  const shown = searching || showAll ? rows : rows.slice(0, FIRST);
  for (const { rec, R } of shown) {
    const wrap = document.createElement("div"); wrap.className = "s-item";
    const row = document.createElement("div"); row.className = "s-row";
    row.innerHTML = `<div class="s-main"><div class="s-name">${rec.sub}</div><div class="s-meta">${rec.tier}, ${rec.auth_class}, ${rec.registrar}${rec.hops?.length ? ", delegated" : ""}</div></div>
      <span class="s-chip ${rec.revoked ? "no" : "ok"}">${rec.revoked ? "REVOKED" : "ACTIVE"}</span>
      <button class="s-verify" type="button">Verify ↧</button>`;
    const detail = document.createElement("div"); detail.className = "s-detail"; detail.hidden = true; detail.setAttribute("aria-live", "polite");
    row.querySelector(".s-verify").addEventListener("click", () => { if (!detail.hidden) { detail.hidden = true; return; } verifyRow(rec, R, detail); });
    wrap.appendChild(row); wrap.appendChild(detail); t.appendChild(wrap);
  }
  if (shown.length < rows.length) {
    const more = document.createElement("button"); more.type = "button"; more.className = "btn btn-ghost s-more";
    more.textContent = `Show all ${rows.length} passports`;
    more.addEventListener("click", () => { showAll = true; render(rows); t.querySelectorAll(".s-verify")[FIRST]?.focus(); });
    t.appendChild(more);
  }
}

// today: check with this device's clock. Otherwise the check is for the time the record was made, and says so.
function verifyRow(rec, R, detail, today = false) {
  detail.hidden = false; const refocus = detail.contains(document.activeElement); detail.innerHTML = `<div class="s-verd pend">Running the verifier in your browser…</div>`;
  setTimeout(() => {
    const wire = toWire(rec, R), now = today ? nowSeconds() : NOW;
    wire.presentation = at(wire.presentation, now);
    let v; try { v = runVector(wire); } catch (e) { detail.innerHTML = `<div class="s-verd no">ERROR: ${e.message}</div>`; return; }
    const ok = v.verdict === "valid";
    let ev = ""; try { ev = serializeVerdictEvent(verdictEvent(wire.presentation, v, now)); } catch {}
    detail.innerHTML = `<div class="s-verd ${ok ? "ok" : "no"}">${ok ? "VALID" : "INVALID: " + (v.reason || "")}</div>
      <p class="s-day">${today ? todayWords({ valid: ok, reason: v.reason, now, issuedAt: wire.presentation.status_issued_at, freshness: wire.presentation.freshness, means: MEANS[v.reason] }) : recordDay(NOW, REG.clock === "wall", ok)}</p>
      <div class="cta-row"><button class="btn btn-ghost s-today" type="button">${today ? "Check for the day of the record" : "Check with today’s clock"}</button></div>
      <div class="s-fields">
        <div><span>AINRA Number</span>did:ainra:${rec.sub.replace(/^ainra:/, "").replace(/@.*/, "")}</div>
        <div><span>Version</span>${rec.version}</div>
        <div><span>Keys</span>ED25519 + ML-DSA-65</div>
        <div><span>Checkpoint</span>height ${rec.checkpoint_size}, root ${String(rec.checkpoint_root).slice(0, 18)}…</div>
      </div>
      ${ev ? `<div class="s-event">${ev}</div>` : ""}
      ${ok ? `<div class="s-note">This tab worked out the proof that the passport is in the log again by itself.</div>` : ""}`;
    const other = detail.querySelector(".s-today");
    other.addEventListener("click", () => verifyRow(rec, R, detail, !today));
    if (refocus) other.focus({ preventScroll: true });   // the button that was pressed is gone: its place keeps the focus
  }, 120);
}

function down(html) { const u = $("#s-down"); if (u) { u.innerHTML = html; u.hidden = false; } const f = $("#s-flow"); if (f) f.hidden = true; }
boot();
