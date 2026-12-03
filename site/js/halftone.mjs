// SPDX-License-Identifier: Apache-2.0 OR MIT
// A halftone sky over our own subject: the top of a globe with its lines of latitude and longitude, rising from the
// foot of the picture. One ink on paper; the size of each dot is the picture. Written here; nothing is fetched.
// The sky is solid at the top and thins to paper at the foot, so text can sit there. Lines of the globe are paper on
// blue where the sky is dark and blue on paper where it is light, as in a printed halftone.
const smooth = (a, b, x) => { const t = Math.min(1, Math.max(0, (x - a) / (b - a))); return t * t * (3 - 2 * t); };

// coverage (0..1) of ink at a point; W,H in CSS px; rot in radians
export function coverage(x, y, W, H, rot, o) {
  const t = y / H, foot = 1 - smooth(o.footFrom, o.footTo, t);     // clean paper at the very foot, for text
  let c = o.top * (1 - smooth(o.fadeFrom, o.fadeTo, t));
  const R = Math.max(W * o.radiusW, H * o.radiusH), cx = W / 2, cy = H * o.horizon + R;
  const X = (x - cx) / R, Y = (y - cy) / R, d2 = X * X + Y * Y;
  if (d2 >= 1) {                                   // sky: a thin lighter band just above the rim, like air
    const d = (Math.sqrt(d2) - 1) * R; if (d < o.cell * 2.2) c *= 0.9 + 0.1 * (d / (o.cell * 2.2));
    return c * foot;
  }
  const Z = Math.sqrt(1 - d2), ux = X, uy = -Y, uz = Z, s = Math.sin(o.tilt), k = Math.cos(o.tilt);
  const lat = Math.asin(Math.max(-1, Math.min(1, uy * k + uz * s)));
  const lon = Math.atan2(uy * s - uz * k, ux) + rot;
  const dLat = Math.abs(lat - Math.round(lat / o.dLat) * o.dLat) * R;
  const dLon = Math.abs(lon - Math.round(lon / o.dLon) * o.dLon) * Math.cos(lat) * R;
  const rim = (1 - Math.sqrt(d2)) * R;
  const dist = Math.min(dLat, dLon, rim * 0.8), lw = o.cell * 0.8;
  const line = 1 - smooth(lw * 0.25, lw * 1.15, dist);
  c = Math.min(1, c + o.body * (1 - t * 0.6));     // the globe is a little darker than the sky behind it
  const target = c > 0.5 ? c * 0.3 : Math.min(0.74, c + 0.42);
  return (c + (target - c) * line) * foot;
}

const radius = (c, s) => c <= 0 ? 0 : c <= 0.785 ? s * Math.sqrt(c / Math.PI) : s * (0.5 + 0.2071 * (c - 0.785) / 0.215);

export function drawSky(canvas, rot, opts = {}) {
  const o = { cell: 6, top: 0.95, fadeFrom: 0.34, fadeTo: 0.99, footFrom: 0.84, footTo: 0.945, horizon: 0.58, radiusW: 0.6, radiusH: 0.95, tilt: 0.62,
    dLat: Math.PI / 18, dLon: Math.PI / 12, body: 0.1, ink: "#2346D8", paper: "#F5F6F3", ...opts };
  const dpr = Math.min(2, window.devicePixelRatio || 1), W = canvas.clientWidth, H = canvas.clientHeight;
  if (canvas.width !== Math.round(W * dpr) || canvas.height !== Math.round(H * dpr)) { canvas.width = Math.round(W * dpr); canvas.height = Math.round(H * dpr); }
  const g = canvas.getContext("2d"); g.setTransform(dpr, 0, 0, dpr, 0, 0);
  g.fillStyle = o.paper; g.fillRect(0, 0, W, H); g.fillStyle = o.ink; g.beginPath();
  const s = o.cell, x0 = ((W / 2) % s) - s / 2;                    // a dot column sits on the centre line: symmetry
  for (let y = s / 2; y < H + s; y += s) for (let x = x0; x < W + s; x += s) {
    const r = radius(coverage(x, y, W, H, rot, o), s);
    if (r > 0.35) { g.moveTo(x + r, y); g.arc(x, y, r, 0, 6.2832); }
  }
  g.fill();
}

// The window: a globe of points on ink, turning slowly. Points in front are larger and paper; those behind are
// smaller and a solid mid-tone (no transparency).
export function makeGlobe(n = 720) {
  const P = []; for (let i = 0; i < n; i++) { const y = 1 - 2 * (i + 0.5) / n, r = Math.sqrt(1 - y * y), a = i * 2.39996323; P.push([Math.cos(a) * r, y, Math.sin(a) * r]); }
  return P;
}
export function drawGlobe(canvas, P, rot, o = {}) {
  const ink = o.ink || "#0B1220", front = o.front || "#F5F6F3", back = o.back || "#4A5568";
  const dpr = Math.min(2, window.devicePixelRatio || 1), W = canvas.clientWidth, H = canvas.clientHeight;
  if (canvas.width !== Math.round(W * dpr) || canvas.height !== Math.round(H * dpr)) { canvas.width = Math.round(W * dpr); canvas.height = Math.round(H * dpr); }
  const g = canvas.getContext("2d"); g.setTransform(dpr, 0, 0, dpr, 0, 0); g.fillStyle = ink; g.fillRect(0, 0, W, H);
  const R = Math.min(W, H) * 0.4, cx = W / 2, cy = H / 2, ca = Math.cos(rot), sa = Math.sin(rot), ct = Math.cos(0.36), st = Math.sin(0.36);
  for (const pass of [0, 1]) {
    g.fillStyle = pass ? front : back; g.beginPath();
    for (const [x, y, z] of P) {
      const x1 = x * ca + z * sa, z1 = -x * sa + z * ca, y2 = y * ct - z1 * st, z2 = y * st + z1 * ct;
      if ((z2 > 0) !== !!pass) continue;
      const r = pass ? 0.9 + 1.1 * z2 : 0.7, px = cx + x1 * R, py = cy - y2 * R;
      g.moveTo(px + r, py); g.arc(px, py, r, 0, 6.2832);
    }
    g.fill();
  }
}
