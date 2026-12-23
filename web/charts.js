'use strict';
/* Two small charts. Colours belong to who did it, everywhere: people are red, machines are blue. */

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
      if ((rows.length - 1 - i) % every === 0) s.append(svg('text', { x: Math.min(left + step * (i + 0.5), W - 18), y: H - 8, 'text-anchor': 'middle' }, r.label));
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
