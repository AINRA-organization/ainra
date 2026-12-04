// SPDX-License-Identifier: Apache-2.0 OR MIT
// Two small effects on the home page, written here; nothing is fetched beyond the film's own first picture.
//   1. Dot reveal    after the page's intro, the film's first picture arrives as a grid of small dots that grow
//                    into large pixels and give way to the film. Once, about a second and a half.
//   2. Warped grid   behind the statement above the two ways in: a fine wire grid bent toward one point, breathing
//                    slowly; the point follows the pointer where there is one.
// Both live on the page's one motion loop (motion.mjs): with the Motion switch off or under reduced motion the first
// does not run at all and the second is one still picture. The first costs the same a frame whatever the screen (a
// few canvas calls, not one for each dot); the second draws one path, which stops growing above 1920 px wide.
import { register, motionOn } from "./motion.mjs";

const dpr = () => Math.min(2, window.devicePixelRatio || 1);
const fit = (cv) => { const w = cv.clientWidth, h = cv.clientHeight, d = dpr();
  if (cv.width !== Math.round(w * d) || cv.height !== Math.round(h * d)) { cv.width = Math.round(w * d); cv.height = Math.round(h * d); }
  const g = cv.getContext("2d"); g.setTransform(d, 0, 0, d, 0, 0); return [g, w, h]; };
const css = (n) => getComputedStyle(document.documentElement).getPropertyValue(n).trim();

// 1 ── Dot reveal ───────────────────────────────────────────────────────────────────────────────────────────────────
(function dots() {
  const film = document.querySelector(".g-hero__film"), v = film && film.querySelector("video");
  if (!film || !v || !motionOn() || navigator.connection?.saveData) return;
  // the same picture the film shows: the page gives narrow and tall screens their own (as reveal.mjs chooses it)
  const src = (matchMedia("(max-width:700px),(max-aspect-ratio:5/4)").matches && v.dataset.posterM) || v.getAttribute("poster"); if (!src) return;
  const cv = document.createElement("canvas"); cv.className = "fx-dots"; cv.setAttribute("aria-hidden", "true");
  const end = () => { cv.classList.add("is-done"); setTimeout(() => cv.remove(), 700); };
  const img = new Image(); img.decoding = "async"; img.onerror = () => cv.remove();
  img.onload = () => {
    if (!motionOn()) return;
    film.appendChild(cv);
    const [g, W, H] = fit(cv); if (!W || !H) { cv.remove(); return; }
    const d = dpr(), cell = W < 700 ? 9 : 13, cols = Math.ceil(W / cell), rows = Math.ceil(H / cell);
    const off = document.createElement("canvas"); off.width = cols; off.height = rows; const o = off.getContext("2d");
    // cropped as the film is: object-fit cover, at the film's own object-position, so the hand-over lines up
    const ir = img.width / img.height, r = W / H, sw = ir > r ? img.height * r : img.width, sh = ir > r ? img.height : img.width / r;
    const pos = getComputedStyle(v).objectPosition.split(" ").map((s) => (s.endsWith("%") ? parseFloat(s) / 100 : 0.5)), ox = pos[0] ?? 0.5, oy = pos[1] ?? 0.5;
    o.drawImage(img, (img.width - sw) * ox, (img.height - sh) * oy, sw, sh, 0, 0, cols, rows);
    const paper = css("--paper") || "#F5F6F3", dot = document.createElement("canvas"); dot.width = dot.height = Math.round(cell * d);
    const dg = dot.getContext("2d");
    // the picture as large pixels, cut to a pattern of dots of this frame's radius, with paper put behind
    const paint = (p) => {
      const e = p * p * (3 - 2 * p), rad = cell * (0.16 + 0.6 * e);
      g.globalCompositeOperation = "source-over"; g.clearRect(0, 0, W, H); g.imageSmoothingEnabled = false;
      g.drawImage(off, 0, 0, cols, rows, 0, 0, cols * cell, rows * cell);
      if (rad < cell * 0.72) {
        dg.clearRect(0, 0, dot.width, dot.height); dg.beginPath(); dg.arc(dot.width / 2, dot.height / 2, rad * d, 0, 6.2832); dg.fill();
        const pat = g.createPattern(dot, "repeat"); if (pat.setTransform) pat.setTransform(new DOMMatrix().scale(1 / d));
        g.globalCompositeOperation = "destination-in"; g.fillStyle = pat; g.fillRect(0, 0, W, H);
      }
      g.globalCompositeOperation = "destination-over"; g.fillStyle = paper; g.fillRect(0, 0, W, H); g.globalCompositeOperation = "source-over";
    };
    paint(0);
    let t = 0, item = null, over = false; const DUR = 1500, hero = film.closest(".g-hero");
    const finish = () => { if (over) return; over = true; item?.remove(); end(); };
    const go = () => { if (item || over) return; item = register({ el: film, name: "dot-reveal", hz: 30, step: (_n, dt) => { t += dt; }, draw(still) {
      if (still || !motionOn()) return finish();                         // the switch was turned off part-way: fade to the film now
      const p = Math.min(1, t / DUR); paint(p); if (p >= 1) finish();
    } }); if (over) item.remove(); };                                     // finished inside register(), before `item` was set
    // begin when the page's own intro has handed over to the hero; never keep the film covered for long
    if (hero && !hero.classList.contains("is-in")) {
      new MutationObserver((_m, ob) => { if (hero.classList.contains("is-in")) { ob.disconnect(); go(); } }).observe(hero, { attributes: true, attributeFilter: ["class"] });
      setTimeout(go, 3200);
    } else go();
    setTimeout(finish, 9000);
  };
  img.src = src;
})();

// 2 ── Warped grid ──────────────────────────────────────────────────────────────────────────────────────────────────
(function grid() {
  const sec = document.querySelector(".g-today"); if (!sec) return;
  const cv = document.createElement("canvas"); cv.className = "fx-grid"; cv.setAttribute("aria-hidden", "true"); sec.prepend(cv);
  let t = 0, mx = 0.5, my = 0.55, tx = 0.5, ty = 0.55;
  if (matchMedia("(hover:hover) and (pointer:fine)").matches) {
    sec.addEventListener("pointermove", (e) => { const r = sec.getBoundingClientRect(); tx = (e.clientX - r.left) / r.width; ty = (e.clientY - r.top) / r.height; }, { passive: true });
    sec.addEventListener("pointerleave", () => { tx = 0.5; ty = 0.55; }, { passive: true });
  }
  const draw = () => {
    const [g, W, H] = fit(cv); if (!W || !H) return;
    // cells: 30 px on narrow screens, 40 px from 700 to 1920 px wide, wider above that, so the path stops growing
    const small = W < 700, step = small ? 30 : Math.max(40, W / 48), seg = small ? 24 : step / 2, cx = mx * W, cy = my * H;
    const k = (small ? 5200 : 12000) * (1 + 0.22 * Math.sin(t / 1400)), soft = 9000;
    g.clearRect(0, 0, W, H); g.strokeStyle = "#DEE2DC"; g.lineWidth = 1; g.beginPath();
    for (let x = (W / 2) % step; x <= W; x += step) for (let y = -seg, first = true; y <= H + seg; y += seg, first = false) {
      const dx = cx - x, dy = cy - y, f = Math.min(0.85, k / (dx * dx + dy * dy + soft)); first ? g.moveTo(x + dx * f, y + dy * f) : g.lineTo(x + dx * f, y + dy * f); }
    for (let y = (H / 2) % step; y <= H; y += step) for (let x = -seg, first = true; x <= W + seg; x += seg, first = false) {
      const dx = cx - x, dy = cy - y, f = Math.min(0.85, k / (dx * dx + dy * dy + soft)); first ? g.moveTo(x + dx * f, y + dy * f) : g.lineTo(x + dx * f, y + dy * f); }
    g.stroke();
  };
  register({ el: sec, name: "warped-grid", hz: 30, step: (_n, dt) => { t += dt; mx += (tx - mx) * 0.1; my += (ty - my) * 0.1; }, draw });
  draw(); addEventListener("resize", draw);
})();
