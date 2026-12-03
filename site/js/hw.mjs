// SPDX-License-Identifier: Apache-2.0 OR MIT
// The halftone band above the footer. The sky is a still print: it is drawn once, and again when the window
// changes size. Only the globe of points in the window turns, on the page's one motion loop (motion.mjs), so it
// stops with the Motion switch and with reduced motion and then shows one still picture. While the band is on
// screen the floating World button steps aside, because the band opens the same page.
import { register, motionOn } from "./motion.mjs";
import { drawSky, makeGlobe, drawGlobe } from "./halftone.mjs";

const band = document.querySelector(".hw"), sky = document.querySelector(".hw__sky"), globe = document.querySelector(".hw__globe");
if (band && sky && globe) {
  const P = makeGlobe(), opts = () => (innerWidth < 640 ? { cell: 5, horizon: 0.7, radiusH: 0.7 } : { cell: 6, horizon: 0.6 });
  let t = 0, w = 0, h = 0;
  const print = () => { if (sky.clientWidth === w && sky.clientHeight === h) return; w = sky.clientWidth; h = sky.clientHeight; drawSky(sky, 0.8, opts()); };
  const draw = () => { print(); drawGlobe(globe, P, t * 0.00012); };
  register({ el: globe, name: "halftone-window", hz: 30, step: (_now, dt) => { t += dt; }, draw });
  draw(!motionOn());
  addEventListener("resize", draw);
  if ("IntersectionObserver" in window)
    new IntersectionObserver(([e]) => document.documentElement.classList.toggle("hw-in", e.intersectionRatio > 0.35), { threshold: [0, 0.35, 0.6] }).observe(band);
}
