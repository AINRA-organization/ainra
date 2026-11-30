// SPDX-License-Identifier: Apache-2.0 OR MIT
// The loading mark as liquid chrome: the AINRA mark, drawn a little heavier, as polished metal that moves slowly.
// Written here; nothing is uploaded and nothing is fetched. The mark is drawn to a small canvas (its shape, and a
// blurred copy that serves as a height). One fragment shader takes the height's slope, over a neighbourhood wide
// enough that its 8-bit steps do not show, as a surface normal, and the normal looks up a small studio: a bright
// ceiling, a dark line at the horizon, a grey floor. A slow ripple moves the surface. It stays the plain mark when
// the browser cannot blur a canvas, has no WebGL2, or the reader asked for less motion.
const VS = `#version 300 es
layout(location=0) in vec2 aP; out vec2 vUv; void main(){ vUv = aP * 0.5 + 0.5; gl_Position = vec4(aP, 0.0, 1.0); }`;
const FS = `#version 300 es
precision highp float; in vec2 vUv; uniform sampler2D uM; uniform float uT; uniform vec3 uInk; uniform float uPx; out vec4 o;
float H(vec2 p){ return texture(uM, p).g; }
vec4 shade(vec2 uv){
  vec2 p = uv + 0.0016 * vec2(sin(uv.y * 17.0 + uT * 0.9) + sin(uv.x * 11.0 - uT * 0.6), cos(uv.x * 15.0 + uT * 0.8) + sin(uv.y * 9.0 + uT * 0.5));
  float a = texture(uM, p).r, e = uPx * 1.6, hx = 0.0, hy = 0.0;
  for (int i = 1; i <= 4; i++) { float d = e * float(i), w = 1.0 / float(i);
    float ne = H(p + vec2(d, d)), nw = H(p + vec2(-d, d)), se = H(p + vec2(d, -d)), sw = H(p + vec2(-d, -d));
    hx += w * (H(p + vec2(d, 0.0)) - H(p - vec2(d, 0.0)) + 0.5 * (ne - nw + se - sw));
    hy += w * (H(p + vec2(0.0, d)) - H(p - vec2(0.0, d)) + 0.5 * (ne - se + nw - sw)); }
  vec3 n = normalize(vec3(-hx * 3.4, -hy * 3.4, 1.0)), r = reflect(vec3(0.0, 0.0, -1.0), n);
  float y = r.y * 1.25 + 0.1 * sin(uT * 0.35 + r.x * 3.0), q1 = (y - 0.02) / 0.085, q2 = (y - 0.46) / 0.05;
  vec3 col = mix(vec3(0.30, 0.31, 0.34), vec3(0.62, 0.64, 0.68), smoothstep(-0.9, -0.1, y));
  col = mix(col, vec3(0.99, 0.995, 1.0), smoothstep(-0.02, 0.75, y));
  col = mix(col, uInk, exp(-q1 * q1) * 0.92);
  col = mix(col, vec3(0.42, 0.45, 0.50), exp(-q2 * q2) * 0.55);
  col += vec3(0.9) * pow(max(0.0, dot(n, normalize(vec3(-0.35, 0.55, 0.76)))), 60.0);
  float rim = smoothstep(0.0, 0.5, a) * (1.0 - smoothstep(0.75, 1.0, a)); col = mix(col, uInk, rim * 0.55);
  return vec4(clamp(col, 0.0, 1.0) * a, a);
}
void main(){   // four samples a pixel, on a turned grid, so the dark lines of the thin rings stay whole
  vec2 u = vec2(0.125, 0.375) * uPx, v = vec2(0.375, -0.125) * uPx;
  o = 0.25 * (shade(vUv + u) + shade(vUv - u) + shade(vUv + v) + shade(vUv - v));
}`;
export function metalMark(canvas, plain, ink, RM) {
  if (RM.matches) return;
  const S = canvas.width, src = document.createElement("canvas"); src.width = src.height = S; const c = src.getContext("2d");
  if (!("filter" in c)) return;
  const k = S / 112, draw = (w) => {
    c.save(); c.scale(k, k); c.lineCap = "round"; c.strokeStyle = c.fillStyle = "#fff";
    c.lineWidth = 3 * w; c.stroke(new Path2D("M 98.4 33.5 A 48 48 0 1 1 78.5 13.6")); c.fill(new Path2D("M 80.6 11.5 L 83.4 18.5 L 76.4 15.7 Z"));
    for (const [r, lw] of [[36, 1.2], [26, 1.6]]) { c.lineWidth = lw * w; c.beginPath(); c.arc(56, 56, r, 0, 7); c.stroke(); }
    c.lineWidth = 1 * w; c.beginPath(); c.ellipse(56, 56, 11, 26, 0, 0, 7); c.stroke(); c.lineWidth = 1.1 * w; c.beginPath(); c.moveTo(30, 56); c.lineTo(82, 56); c.stroke();
    c.beginPath(); c.arc(56, 56, 2.4 * Math.sqrt(w), 0, 7); c.fill(); c.restore();
  };
  draw(2.1); const sharp = c.getImageData(0, 0, S, S);
  c.clearRect(0, 0, S, S); c.filter = `blur(${Math.round(S / 34)}px)`; draw(2.6); c.filter = "none"; const soft = c.getImageData(0, 0, S, S);
  const px = new Uint8Array(S * S * 4); for (let i = 0; i < S * S; i++) { px[i * 4] = sharp.data[i * 4 + 3]; px[i * 4 + 1] = soft.data[i * 4 + 3]; px[i * 4 + 3] = 255; }
  const gl = canvas.getContext("webgl2", { alpha: true, premultipliedAlpha: true, antialias: false }); if (!gl) return;
  const sh = (t, s) => { const x = gl.createShader(t); gl.shaderSource(x, s); gl.compileShader(x); return x; };
  const p = gl.createProgram(); gl.attachShader(p, sh(gl.VERTEX_SHADER, VS)); gl.attachShader(p, sh(gl.FRAGMENT_SHADER, FS)); gl.linkProgram(p);
  if (!gl.getProgramParameter(p, gl.LINK_STATUS)) return;
  gl.useProgram(p); gl.bindBuffer(gl.ARRAY_BUFFER, gl.createBuffer()); gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 3, -1, -1, 3]), gl.STATIC_DRAW); gl.enableVertexAttribArray(0); gl.vertexAttribPointer(0, 2, gl.FLOAT, false, 0, 0);
  gl.bindTexture(gl.TEXTURE_2D, gl.createTexture()); gl.pixelStorei(gl.UNPACK_FLIP_Y_WEBGL, true); gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, S, S, 0, gl.RGBA, gl.UNSIGNED_BYTE, px);
  gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR); gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE); gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE);
  const uT = gl.getUniformLocation(p, "uT"), uInk = gl.getUniformLocation(p, "uInk"), boot = canvas.closest(".boot");
  canvas.hidden = false; canvas.parentElement.classList.add("metal"); void plain;
  gl.uniform1f(gl.getUniformLocation(p, "uPx"), 1 / S);
  const t0 = performance.now(); const frame = (now) => {
    if (boot && boot.classList.contains("done") && now - t0 > 800 && getComputedStyle(boot).visibility === "hidden") return;      // stop once the loading screen has gone
    gl.viewport(0, 0, S, S); gl.clearColor(0, 0, 0, 0); gl.clear(gl.COLOR_BUFFER_BIT); gl.uniform1f(uT, (now - t0) / 1000); gl.uniform3f(uInk, ...ink()); gl.drawArrays(gl.TRIANGLES, 0, 3);
    requestAnimationFrame(frame);
  };
  requestAnimationFrame(frame);
}
