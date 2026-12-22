'use strict';
/* A small QR code writer (byte mode, error correction L, versions 1 to 10), so that the two-factor key never has to
   leave the browser to become a picture. */

const QR = (() => {
  const EC = [0, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18]; // error correction bytes per block
  const BLOCKS = [0, [1, 19], [1, 34], [1, 55], [1, 80], [1, 108], [2, 68], [2, 78], [2, 97], [2, 116], [2, 68, 2, 69]];
  const ALIGN = [0, [], [6, 18], [6, 22], [6, 26], [6, 30], [6, 34], [6, 22, 38], [6, 24, 42], [6, 26, 46], [6, 28, 50]];
  const exp = [], log = [];
  for (let i = 0, x = 1; i < 255; i++) { exp[i] = x; log[x] = i; x <<= 1; if (x > 255) x ^= 0x11d; }
  const mul = (a, b) => (a && b ? exp[(log[a] + log[b]) % 255] : 0);

  function correction(data, n) {
    let g = [1];
    for (let i = 0; i < n; i++) { const next = Array(g.length + 1).fill(0); g.forEach((c, j) => { next[j] ^= c; next[j + 1] ^= mul(c, exp[i]); }); g = next; }
    const r = [...data, ...Array(n).fill(0)];
    for (let i = 0; i < data.length; i++) { const f = r[i]; if (f) g.forEach((c, j) => { r[i + j] ^= mul(c, f); }); }
    return r.slice(data.length);
  }

  function codewords(bytes) {
    let v = 1, sizes;
    for (; ; v++) {
      if (v > 10) throw new Error('too long for a QR code');
      sizes = []; for (let i = 0; i < BLOCKS[v].length; i += 2) for (let k = 0; k < BLOCKS[v][i]; k++) sizes.push(BLOCKS[v][i + 1]);
      if (bytes.length + (v > 9 ? 3 : 2) <= sizes.reduce((a, b) => a + b)) break;
    }
    const room = sizes.reduce((a, b) => a + b), bits = [];
    const put = (x, n) => { for (let i = n - 1; i >= 0; i--) bits.push((x >> i) & 1); };
    put(4, 4); put(bytes.length, v > 9 ? 16 : 8); bytes.forEach((b) => put(b, 8)); put(0, Math.min(4, room * 8 - bits.length)); while (bits.length % 8) bits.push(0);
    const d = []; for (let i = 0; i < bits.length; i += 8) d.push(parseInt(bits.slice(i, i + 8).join(''), 2));
    for (let i = 0; d.length < room; i++) d.push(i % 2 ? 0x11 : 0xec);
    let at = 0; const parts = sizes.map((n) => d.slice(at, at += n)), ec = parts.map((p) => correction(p, EC[v])), out = [];
    for (let i = 0; i < Math.max(...sizes); i++) parts.forEach((p) => { if (i < p.length) out.push(p[i]); });
    for (let i = 0; i < EC[v]; i++) ec.forEach((p) => out.push(p[i]));
    return [v, out];
  }

  const MASKS = [(r, c) => (r + c) % 2, (r) => r % 2, (r, c) => c % 3, (r, c) => (r + c) % 3, (r, c) => (Math.floor(r / 2) + Math.floor(c / 3)) % 2, (r, c) => ((r * c) % 2) + ((r * c) % 3), (r, c) => (((r * c) % 2) + ((r * c) % 3)) % 2, (r, c) => (((r + c) % 2) + ((r * c) % 3)) % 2];
  const remainder = (x, poly, n) => { let r = x << n; const top = 31 - Math.clz32(poly); while (r && 31 - Math.clz32(r) >= top) r ^= poly << (31 - Math.clz32(r) - top); return (x << n) | r; };

  function draw(v, words, mask) {
    const n = 17 + 4 * v, m = Array.from({ length: n }, () => Array(n).fill(0)), fixed = m.map((r) => [...r]);
    const set = (r, c, on) => { if (r >= 0 && c >= 0 && r < n && c < n) { m[r][c] = on ? 1 : 0; fixed[r][c] = 1; } };
    for (let i = 0; i < n; i++) { set(6, i, i % 2 === 0); set(i, 6, i % 2 === 0); }
    for (const [r, c] of [[3, 3], [3, n - 4], [n - 4, 3]]) for (let y = -4; y <= 4; y++) for (let x = -4; x <= 4; x++) { const d = Math.max(Math.abs(x), Math.abs(y)); set(r + y, c + x, d !== 2 && d !== 4); }
    const a = ALIGN[v], last = a.length - 1;
    a.forEach((r, i) => a.forEach((c, j) => { if ((!i && !j) || (!i && j === last) || (i === last && !j)) return; for (let y = -2; y <= 2; y++) for (let x = -2; x <= 2; x++) set(r + y, c + x, Math.max(Math.abs(x), Math.abs(y)) !== 1); }));
    const f = remainder((1 << 3) | mask, 0x537, 10) ^ 0x5412;
    for (let i = 0; i < 15; i++) {
      const on = (f >> i) & 1;
      if (i < 6) set(i, 8, on); else if (i < 8) set(i + 1, 8, on); else if (i === 8) set(8, 7, on); else set(8, 14 - i, on);
      if (i < 8) set(8, n - 1 - i, on); else set(n - 15 + i, 8, on);
    }
    set(n - 8, 8, 1);
    if (v > 6) { const x = remainder(v, 0x1f25, 12); for (let i = 0; i < 18; i++) { const r = Math.floor(i / 3), c = n - 11 + (i % 3); set(r, c, (x >> i) & 1); set(c, r, (x >> i) & 1); } }
    let k = 0, up = true;
    for (let right = n - 1; right > 0; right -= 2, up = !up) {
      if (right === 6) right--;
      for (let i = 0; i < n; i++) for (const c of [right, right - 1]) { const r = up ? n - 1 - i : i; if (fixed[r][c]) continue; const bit = k < words.length * 8 ? (words[k >> 3] >> (7 - (k & 7))) & 1 : 0; k++; m[r][c] = bit ^ (MASKS[mask](r, c) ? 0 : 1); }
    }
    return m;
  }

  function penalty(m) {
    const n = m.length; let p = 0, dark = 0;
    for (const g of [m, m[0].map((_, c) => m.map((r) => r[c]))]) for (const row of g) {
      const s = row.join(''); for (const run of s.match(/0+|1+/g)) if (run.length > 4) p += run.length - 2;
      for (let i = 0; i + 11 <= n; i++) { const x = s.substr(i, 11); if (x === '10111010000' || x === '00001011101') p += 40; }
    }
    m.forEach((row, r) => row.forEach((x, c) => { dark += x; if (r && c && x === m[r - 1][c] && x === row[c - 1] && x === m[r - 1][c - 1]) p += 3; }));
    return p + 10 * Math.floor(Math.abs((dark * 20) / (n * n) - 10));
  }

  // rows of 0 and 1
  return (text) => { const [v, words] = codewords([...new TextEncoder().encode(text)]); return MASKS.map((_, i) => draw(v, words, i)).reduce((a, b) => (penalty(b) < penalty(a) ? b : a)); };
})();

function qrCode(text, label) {
  const m = QR(text), n = m.length, ns = 'http://www.w3.org/2000/svg', svg = document.createElementNS(ns, 'svg'), path = document.createElementNS(ns, 'path');
  svg.setAttribute('viewBox', `-4 -4 ${n + 8} ${n + 8}`); svg.setAttribute('class', 'qr'); svg.setAttribute('role', 'img'); svg.setAttribute('aria-label', label); svg.setAttribute('shape-rendering', 'crispEdges');
  path.setAttribute('d', m.map((row, y) => row.map((on, x) => (on ? `M${x} ${y}h1v1h-1z` : '')).join('')).join('')); svg.append(path);
  return svg;
}
