'use strict';
/* The charts. Colours belong to who did it, everywhere: people are red, machines are blue. */

const SERIES = { human: ['People', 's1'], machine: ['CI and servers', 's2'], changes: ['Changes', 's1'] };
const svg = (tag, attrs, ...kids) => {
  const el = document.createElementNS('http://www.w3.org/2000/svg', tag);
  for (const [k, v] of Object.entries(attrs || {})) if (v != null) el.setAttribute(k, v);
  el.append(...kids.filter((k) => k != null));
  return el;
};
const utcDay = (ts, opt) => new Date(ts * 1000).toLocaleDateString(undefined, { timeZone: 'UTC', day: 'numeric', month: 'short', ...opt });

// Ninety single days don't fit on a phone, so long ranges are shown by week.
function buckets(daily) {
  if (daily.length <= 31) return daily.map((d) => ({ ...d, label: utcDay(d.day), long: utcDay(d.day, { weekday: 'long' }) }));
  const out = [];
  for (let end = daily.length; end > 0; end -= 7) {
    const part = daily.slice(Math.max(0, end - 7), end), sum = (k) => part.reduce((n, d) => n + d[k], 0);
    out.unshift({ label: utcDay(part[0].day), long: utcDay(part[0].day) + ' to ' + utcDay(part[part.length - 1].day), human: sum('human'), machine: sum('machine'), changes: sum('changes') });
  }
  return out;
}

function niceTop(max) {
  if (max <= 4) return 4;
  const p = 10 ** Math.floor(Math.log10(max));
  return [1, 2, 4, 5, 8, 10].map((m) => m * p).find((v) => v >= max);
}

// Columns over time, stacked when there is more than one series.
function columnChart(title, sub, rows, keys) {
  const H = 190, top = 12, base = 160, left = 44;
  const total = (r) => keys.reduce((n, k) => n + r[k], 0);
  const max = niceTop(Math.max(...rows.map(total), 0)), y = (v) => base - (v / max) * (base - top);
  const peak = rows.reduce((a, b) => (total(b) > total(a) ? b : a), rows[0]);
  const tip = h('div', { class: 'tip', hidden: true });
  const plot = h('div', { class: 'plot', tabindex: '0', role: 'img', 'aria-label': `${title}. Highest: ${num(total(peak))}, ${peak.long}. Use the arrow keys to read each column, or open the table below.` });
  let at = -1, marks = [], W = 0;

  function show(i) {
    marks.forEach((m, j) => m.classList.toggle('dim', i >= 0 && j !== i));
    at = i; tip.hidden = i < 0; if (i < 0) return;
    const r = rows[i];
    tip.replaceChildren(h('b', null, r.long), ...[...keys].reverse().map((k) => h('div', null, h('i', { class: 'key ' + SERIES[k][1] }), h('span', null, SERIES[k][0]), h('b', null, num(r[k])))));
    const x = left + ((W - left) / rows.length) * (i + 0.5);
    tip.style.left = Math.min(Math.max(x - tip.offsetWidth / 2, 0), Math.max(0, W - tip.offsetWidth)) + 'px';
    tip.style.top = Math.max(0, y(total(r)) - tip.offsetHeight - 10) + 'px';
  }

  function draw() {
    W = plot.clientWidth; if (!W) return;
    const step = (W - left) / rows.length, w = Math.max(2, Math.min(24, step - 2)), every = Math.ceil(rows.length / Math.max(2, Math.floor((W - left) / 74)));
    const s = svg('svg', { width: W, height: H, 'aria-hidden': 'true' });
    for (const v of [0, max / 2, max]) {
      s.append(svg('line', { x1: left, x2: W, y1: y(v) + 0.5, y2: y(v) + 0.5, class: 'gl' }), svg('text', { x: left - 8, y: y(v) + 4, 'text-anchor': 'end' }, num(v)));
    }
    marks = rows.map((r, i) => {
      const g = svg('g', { class: 'col' }), x = left + step * (i + 0.5) - w / 2;
      let sum = 0; const last = keys.filter((k) => r[k]).pop();
      for (const k of keys) {
        if (!r[k]) continue;
        const a = y(sum), gap = sum ? 2 : 0; sum += r[k];
        const hgt = Math.max(1, a - y(sum) - gap), y0 = a - gap - hgt, rad = k === last ? Math.min(4, w / 2, hgt) : 0; // only the data end is round
        g.append(svg('path', { class: SERIES[k][1], d: `M${x},${y0 + hgt}V${y0 + rad}Q${x},${y0} ${x + rad},${y0}H${x + w - rad}Q${x + w},${y0} ${x + w},${y0 + rad}V${y0 + hgt}Z` }));
      }
      s.append(g);
      if ((rows.length - 1 - i) % every === 0) s.append(svg('text', { x: Math.min(left + step * (i + 0.5), W - 24), y: H - 8, 'text-anchor': 'middle' }, r.label));
      return g;
    });
    s.addEventListener('pointermove', (e) => { const i = Math.floor((e.clientX - s.getBoundingClientRect().left - left) / step); show(i >= 0 && i < rows.length ? i : -1); });
    s.addEventListener('pointerleave', () => show(-1));
    plot.replaceChildren(s, tip); show(-1);
  }
  plot.addEventListener('keydown', (e) => {
    const to = { ArrowLeft: at < 0 ? rows.length - 1 : at - 1, ArrowRight: at + 1, Home: 0, End: rows.length - 1, Escape: -1 }[e.key];
    if (to === undefined) return;
    e.preventDefault(); show(Math.min(rows.length - 1, Math.max(e.key === 'Escape' ? -1 : 0, to)));
  });
  plot.addEventListener('blur', () => show(-1));
  new ResizeObserver(() => { if (plot.clientWidth !== W) draw(); }).observe(plot);
  requestAnimationFrame(draw);
  return h('figure', { class: 'chart' },
    h('figcaption', null, h('h3', null, title), h('p', { class: 'muted small' }, sub)),
    keys.length > 1 ? h('div', { class: 'legend small' }, keys.map((k) => h('span', null, h('i', { class: 'key ' + SERIES[k][1] }), SERIES[k][0]))) : null,
    plot,
    h('details', null, h('summary', null, 'Show as a table'), h('div', { class: 'scroll' }, h('table', { class: 'list nums' },
      h('thead', null, h('tr', null, h('th', null, 'When'), keys.map((k) => h('th', null, SERIES[k][0])))),
      h('tbody', null, [...rows].reverse().map((r) => h('tr', null, h('td', null, r.long), keys.map((k) => h('td', null, num(r[k])))))))))) ;
}

// One horizontal bar inside a table row; the number next to it says the same.
function meter(parts, max, label) {
  const total = parts.reduce((n, [, v]) => n + v, 0);
  return h('div', { class: 'meter', title: label || null }, h('div', { class: 'track' }, parts.filter(([, v]) => v).map(([c, v]) => h('i', { class: c, style: `width:${(v / (max || 1)) * 100}%` }))), h('span', null, num(total)));
}

// How much of something is done, as a ring with the numbers inside.
function ring(done, all, small) {
  const r = 42, len = 2 * Math.PI * r, part = all ? done / all : 1;
  return h('div', { class: 'ring' + (small ? ' small' : ''), role: 'img', 'aria-label': `${done} of ${all}` }, svg('svg', { viewBox: '0 0 100 100', 'aria-hidden': 'true' }, svg('circle', { cx: 50, cy: 50, r }), part ? svg('circle', { cx: 50, cy: 50, r, 'stroke-dasharray': `${len * part} ${len}` }) : null),
    h('div', { 'aria-hidden': 'true' }, h('b', null, small ? `${done}/${all}` : done), small ? null : h('span', null, `of ${all} passed`)));
}
// A few days as small bars, only to show the shape. The number is next to it.
function spark(daily, of) {
  const v = daily.map(of), max = Math.max(1, ...v);
  return h('div', { class: 'spark', 'aria-hidden': 'true' }, daily.map((d, i) => h('i', { style: `height:${Math.max(6, (v[i] / max) * 100)}%`, title: `${utcDay(d.day)}: ${num(v[i])}` })));
}

// How much of each kind of work there was, now and in the period before. A team signs in a hundred times for each
// token it makes, so every ring stands for ten times the ring inside it.
function radarChart(axes, compare, days, onPick) {
  const top = Math.max(10, ...axes.map((a) => Math.max(a.now, compare ? a.before : 0))), part = (v) => Math.log10(1 + v) / Math.log10(1 + top);
  const rings = []; for (let v = 1; v <= top; v *= 10) rings.push(v);
  const most = axes.reduce((a, b) => (b.now > a.now ? b : a)), tip = h('div', { class: 'tip', hidden: true });
  const plot = h('div', { class: 'plot radar', tabindex: '0', role: 'img', 'aria-label': `What happened in the last ${days} days, by kind. Most: ${most.label}, ${num(most.now)}. Use the arrow keys to go around, or read the list next to it.` });
  let at = -1, W = 0, H = 0, R = 0, dots = [], names = [];
  const pos = (i, r) => { const w = (i / axes.length) * 2 * Math.PI - Math.PI / 2; return [W / 2 + Math.cos(w) * r, H / 2 + Math.sin(w) * r]; };
  const shape = (of) => axes.map((a, i) => pos(i, part(a[of]) * R).map((n) => n.toFixed(1)).join(',')).join(' ');
  function show(i) {
    dots.forEach((d, j) => d.classList.toggle('on', j === i)); names.forEach((d, j) => d.classList.toggle('on', j === i));
    at = i; tip.hidden = i < 0; if (i < 0) return;
    const a = axes[i], [x, y] = pos(i, part(a.now) * R);
    tip.replaceChildren(h('b', null, a.label), h('div', null, h('i', { class: 'key s1' }), h('span', null, `Last ${days} days`), h('b', null, num(a.now))), compare ? h('div', null, h('i', { class: 'key was' }), h('span', null, `${days} days before`), h('b', null, num(a.before))) : '');
    tip.style.left = Math.min(Math.max(x - tip.offsetWidth / 2, 0), Math.max(0, W - tip.offsetWidth)) + 'px';
    tip.style.top = (y - tip.offsetHeight - 14 < 0 ? y + 14 : y - tip.offsetHeight - 14) + 'px';
  }
  function draw() {
    W = plot.clientWidth; if (!W) return;
    R = Math.min(168, W / 2 - 74); H = 2 * R + 64;
    const s = svg('svg', { width: W, height: H, 'aria-hidden': 'true' });
    for (const v of rings) s.append(svg('circle', { cx: W / 2, cy: H / 2, r: part(v) * R, class: 'gl', fill: 'none' }));
    s.append(svg('circle', { cx: W / 2, cy: H / 2, r: R, class: 'gl', fill: 'none' }));
    axes.forEach((a, i) => { const [x, y] = pos(i, R); s.append(svg('line', { x1: W / 2, y1: H / 2, x2: x, y2: y, class: 'gl' })); });
    if (compare) s.append(svg('polygon', { points: shape('before'), class: 'before' }));
    s.append(svg('polygon', { points: shape('now'), class: 'shape' }));
    for (const v of rings) if (part(v) * R > 24) { const [x, y] = [W / 2 + 4, H / 2 - part(v) * R + 13]; s.append(svg('text', { x, y, class: 'ringno' }, v >= 1000 ? num(v / 1000) + 'k' : String(v))); }
    dots = axes.map((a, i) => { const [cx, cy] = pos(i, part(a.now) * R), c = svg('circle', { cx, cy, r: 4.5, class: 'point' }); s.append(c); return c; });
    names = axes.map((a, i) => { const [x, y] = pos(i, R + 14), side = Math.round(x - W / 2); const t = svg('text', { x, y: y + (Math.abs(side) < 5 ? (y < H / 2 ? -2 : 10) : 4), 'text-anchor': Math.abs(side) < 5 ? 'middle' : side > 0 ? 'start' : 'end', class: 'spoke' }, a.label); s.append(t); return t; });
    const near = (e) => { const b = s.getBoundingClientRect(), x = e.clientX - b.left - W / 2, y = e.clientY - b.top - H / 2; return Math.hypot(x, y) > R + 60 ? -1 : (Math.round(((Math.atan2(y, x) + Math.PI / 2) / (2 * Math.PI)) * axes.length) + axes.length) % axes.length; };
    s.addEventListener('pointermove', (e) => show(near(e))); s.addEventListener('pointerleave', () => show(-1));
    s.addEventListener('click', (e) => { const i = near(e); if (i >= 0 && e.pointerType !== 'touch') onPick(axes[i]); else show(i); });
    plot.replaceChildren(s, tip); show(-1);
  }
  plot.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && at >= 0) return onPick(axes[at]);
    const n = axes.length, to = { ArrowRight: (at + 1) % n, ArrowLeft: (at + n - (at < 0 ? 0 : 1)) % n, Escape: -1 }[e.key]; if (to === undefined) return;
    e.preventDefault(); show(to);
  });
  plot.addEventListener('blur', () => show(-1));
  new ResizeObserver(() => { if (plot.clientWidth !== W) draw(); }).observe(plot);
  requestAnimationFrame(draw);
  return plot;
}

// When people work: a week from Monday to Sunday, two hours per field, in the reader's own time zone.
function weekChart(times) {
  const DAYS = [1, 2, 3, 4, 5, 6, 0].map((d) => new Date(2024, 0, 7 + d).toLocaleDateString(undefined, { weekday: 'short' })), hour = (n) => String(n).padStart(2, '0') + ':00';
  const cells = DAYS.map(() => Array(12).fill(0));
  for (const [t, n] of times) { const d = new Date(t * 1000); cells[(d.getDay() + 6) % 7][d.getHours() >> 1] += n; }
  const all = cells.flat(), max = Math.max(1, ...all), best = all.indexOf(max), name = (i) => `${DAYS[Math.floor(i / 12)]}, ${hour((i % 12) * 2)} to ${hour((i % 12) * 2 + 2)}`;
  const level = (n) => (n ? Math.max(1, Math.ceil((n / max) * 4)) : 0), tip = h('div', { class: 'tip', hidden: true });
  let at = -1;
  const boxes = all.map((n) => h('i', { class: 'heat h' + level(n) }));
  const show = (i) => {
    boxes[at]?.classList.remove('on'); at = i; tip.hidden = i < 0; if (i < 0) return;
    const b = boxes[i]; b.classList.add('on'); tip.replaceChildren(h('b', null, name(i)), h('div', null, plural(all[i], 'action')));
    tip.style.left = Math.min(Math.max(b.offsetLeft + b.offsetWidth / 2 - tip.offsetWidth / 2, 0), Math.max(0, plot.clientWidth - tip.offsetWidth)) + 'px';
    tip.style.top = (b.offsetTop - tip.offsetHeight - 8 < 0 ? b.offsetTop + b.offsetHeight + 8 : b.offsetTop - tip.offsetHeight - 8) + 'px';
  };
  const plot = h('div', { class: 'plot week', tabindex: '0', role: 'img', 'aria-label': `When people work. Busiest: ${name(best)}, ${plural(max, 'action')}. Use the arrow keys, or open the table below.`,
    onpointermove: (e) => show(boxes.indexOf(e.target)), onpointerleave: () => show(-1), onblur: () => show(-1), onkeydown: (e) => {
      const step = { ArrowRight: 1, ArrowLeft: -1, ArrowDown: 12, ArrowUp: -12 }[e.key]; if (!step && e.key !== 'Escape') return;
      e.preventDefault(); show(step ? (at < 0 ? best : (at + step + 84) % 84) : -1);
    } },
    DAYS.flatMap((d, i) => [h('span', null, d), ...boxes.slice(i * 12, i * 12 + 12)]), h('span'), [0, 6, 12, 18].map((n) => h('span', { class: 'hr' }, hour(n))), tip);
  return h('figure', { class: 'chart' }, h('figcaption', null, h('h3', null, 'When people work'), h('p', { class: 'muted small' }, all.some(Boolean) ? `Busiest: ${name(best)}. In your time zone, without reading.` : 'Nothing by people in this period.')),
    plot, h('div', { class: 'legend small scale' }, 'Less', [0, 1, 2, 3, 4].map((n) => h('i', { class: 'heat h' + n })), 'More'),
    h('details', null, h('summary', null, 'Show as a table'), h('div', { class: 'scroll' }, h('table', { class: 'list nums' }, h('thead', null, h('tr', null, h('th', null, 'From'), DAYS.map((d) => h('th', null, d)))),
      h('tbody', null, Array.from({ length: 12 }, (_, i) => h('tr', null, h('td', null, hour(i * 2)), cells.map((r) => h('td', null, num(r[i]))))))))));
}
