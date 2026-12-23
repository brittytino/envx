'use strict';
/* envx web UI: plain JavaScript in a few small files, no build step. All DOM is built with textContent (no innerHTML),
   so a value can never become markup. This file has the helpers that every page uses. */

const $app = document.getElementById('app');
const S = { me: null, cfg: null, navTop: 0, inbox: { org: '', n: 0, at: 0 } };

// ---------- building the page ----------
function h(tag, props, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (['value', 'checked', 'selected', 'disabled', 'readOnly'].includes(k)) el[k] = v;
    else el.setAttribute(k, v === true ? '' : v);
  }
  const add = (c) => {
    if (c == null || c === false) return;
    if (Array.isArray(c)) c.forEach(add);
    else el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  };
  kids.forEach(add);
  return el;
}
function icon(name, cls) {
  const NS = 'http://www.w3.org/2000/svg', s = document.createElementNS(NS, 'svg'), p = document.createElementNS(NS, 'path');
  s.setAttribute('viewBox', '0 0 24 24'); s.setAttribute('class', 'i' + (cls ? ' ' + cls : '')); s.setAttribute('aria-hidden', 'true'); p.setAttribute('d', ICONS[name]); s.append(p);
  return s;
}
const iconBtn = (name, label, onclick) => h('button', { type: 'button', class: 'icon ghost sm', title: label, 'aria-label': label, onclick }, icon(name));

// A button that is off while its work runs, and that shows what went wrong.
function btn(label, fn, cls, ic, props) {
  return h('button', { type: 'button', class: cls || '', ...props, onclick: async (e) => {
    const b = e.currentTarget; b.disabled = true;
    try { await fn(e); } catch (x) { fail(x); } finally { b.disabled = false; }
  } }, ic ? icon(ic) : null, label);
}
// A labelled input. The label belongs to the input, so it can be clicked and is read out.
let ids = 0;
function field(label, input, hint) {
  const target = input.matches('input,select,textarea') ? input : input.querySelector('input,select,textarea');
  if (target && !target.id) target.id = 'f' + (++ids);
  return h('div', { class: 'field' }, h('label', { for: target && target.id }, label), input, hint ? h('p', { class: 'hint' }, hint) : null);
}
const check = (label, input) => h('label', { class: 'check' }, input, h('span', null, label));
const pick = (options, value, props) => h('select', props || null, options.map((o) => { const [v, t] = Array.isArray(o) ? o : [o, o]; return h('option', { value: v, selected: String(v) === String(value ?? '') }, t); }));
const pill = (text, cls) => h('span', { class: 'pill' + (cls ? ' ' + cls : '') }, text);
const linkTo = (path, ...kids) => h('a', { href: '#' + path }, ...kids);
const linkBtn = (path, label, ic, cls) => h('a', { href: '#' + path, class: 'btn ' + (cls || '') }, ic ? icon(ic) : null, label);
const command = (t) => h('div', { class: 'cmd' }, h('pre', { tabindex: '0' }, t), iconBtn('copy', 'Copy', () => copy(t)));

// A table that turns into stacked blocks on a phone. The first cell is the block's title.
function table(heads, rows, empty) {
  if (!rows.length) return h('p', { class: 'muted none' }, empty || 'Nothing here.');
  return h('table', { class: 'list stacks' }, h('thead', null, h('tr', null, heads.map((x) => h('th', null, x)))),
    h('tbody', null, rows.map((r) => h('tr', r.props || null, (r.cells || r).map((c, i) => h('td', { 'data-l': i && heads[i] ? heads[i] : null, class: i && !heads[i] ? 'end' : null }, c))))));
}
const section = (title, sub, actions, ...body) => h('section', { class: 'sec' },
  h('div', { class: 'sec-head' }, h('div', null, h('h2', null, title), sub ? h('p', { class: 'muted small' }, sub) : null), actions ? h('div', { class: 'row' }, actions) : null), ...body);

const mount = (...nodes) => { $app.replaceChildren(...nodes); window.scrollTo(0, 0); };
const go = (path) => { location.hash = '#' + path; };
const enc = encodeURIComponent;
const plural = (n, w, many) => n + ' ' + (n === 1 ? w : many || w + 's');
const num = (n) => Number(n || 0).toLocaleString();

// Draws a page again after a change, unless the person has gone to another page meanwhile.
const stay = (draw) => { const page = S.page; return (...a) => page === S.page ? draw(...a) : undefined; };

// ---------- talking to the server ----------
async function api(method, path, body) {
  const opt = { method, headers: { 'X-Requested-With': 'envx' }, credentials: 'same-origin' };
  if (body !== undefined) { opt.headers['Content-Type'] = 'application/json'; opt.body = JSON.stringify(body); }
  // An answer for a page that was left meanwhile must not draw that page over the new one: its code stops here.
  const page = S.page, gone = () => method === 'GET' && page !== S.page && !/^\/(me|config)$|\/inbox$/.test(path), never = new Promise(() => {});
  let r;
  try { r = await fetch('/api' + path, opt); } catch { if (gone()) return never; throw new Error('Can’t reach the server. Check your connection and try again.'); }
  const text = await r.text();
  if (gone()) return never;
  let data; try { data = JSON.parse(text); } catch { data = text; }
  if (r.status === 401 && !path.startsWith('/auth/')) {
    S.me = null;
    if (path !== '/me') go('/login'); // the /me probe fails quietly; callers decide where to go
    throw new Error('Please sign in');
  }
  if (!r.ok) { const e = new Error(sentence((data && data.error) || r.statusText)); e.status = r.status; e.why = (data && data.why) || ''; e.otp = !!(data && data.otp_required); throw e; }
  return data;
}
const sentence = (s) => (s ? s[0].toUpperCase() + s.slice(1) : s);

function toast(msg, bad) {
  const t = h('div', { class: 'toast' + (bad ? ' bad' : '') }, msg);
  document.getElementById('toasts').append(t);
  setTimeout(() => t.remove(), bad ? 6000 : 2400);
}
const fail = (e) => { if (e.message !== 'Please sign in') toast(e.message || String(e), true); };

async function copy(text, label) {
  try { await navigator.clipboard.writeText(text); }
  catch {
    const ta = h('textarea', { value: text }); document.body.append(ta); ta.select();
    try { document.execCommand('copy'); } finally { ta.remove(); }
  }
  toast(label || 'Copied');
}

// ---------- values ----------
// Does this look like a secret? Only used to choose helpful defaults, never to decide what is protected.
const secretLike = (k, v) => v.length > 5 && (/(SECRET|TOKEN|PASS|PWD|PRIVATE|CREDENTIAL|SALT|API_?KEY|ACCESS_?KEY|_KEY$|^KEY$|DSN|WEBHOOK)/i.test(k) && !/(PUBLIC|PUBLISHABLE)/i.test(k) || /:\/\/[^\s/@]*:[^\s/@]+@/.test(v));
// 32 random bytes, in letters that are safe in URLs, shells and .env files.
const randomValue = () => btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32)))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

// ---------- times ----------
function ago(ts) {
  if (!ts) return 'never';
  const s = Math.max(0, Date.now() / 1000 - ts);
  if (s < 60) return 'just now';
  if (s < 3600) return Math.floor(s / 60) + 'm ago';
  if (s < 86400) return Math.floor(s / 3600) + 'h ago';
  if (s < 86400 * 30) return Math.floor(s / 86400) + 'd ago';
  return day(ts);
}
const day = (ts) => new Date(ts * 1000).toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric' });
const exact = (ts) => new Date(ts * 1000).toLocaleString();
const when = (ts) => (ts ? h('time', { datetime: new Date(ts * 1000).toISOString(), title: exact(ts) }, ago(ts)) : 'never');
function until(ts) {
  const s = ts - Date.now() / 1000;
  if (s <= 0) return day(ts);
  if (s < 3600) return `in ${Math.ceil(s / 60)} min`;
  if (s < 86400 * 2) return `in ${plural(Math.round(s / 3600), 'hour')}`;
  return s < 86400 * 60 ? `in ${plural(Math.round(s / 86400), 'day')}` : day(ts);
}

// ---------- dialogs ----------
function modal(title, body, actions, wide) {
  const back = document.activeElement;
  const close = () => { ov.remove(); if (back && back.isConnected) back.focus(); };
  const ov = h('div', { class: 'overlay', onclick: (e) => { if (e.target === ov) close(); } },
    h('div', { class: 'modal' + (wide ? ' big' : ''), role: 'dialog', 'aria-modal': 'true', 'aria-label': title, tabindex: '-1' },
      h('div', { class: 'modal-head' }, h('h2', null, title), iconBtn('close', 'Close', () => close())), body,
      actions ? h('div', { class: 'actions' }, actions(close)) : null));
  ov.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') { e.stopPropagation(); close(); }
    if (e.key === 'Enter' && (e.target.matches('input:not([type=checkbox]):not([type=radio])') || (e.target.matches('textarea') && (e.ctrlKey || e.metaKey)))) {
      const b = ov.querySelector('.actions .primary'); if (b && !b.disabled) { e.preventDefault(); b.click(); }
    }
    if (e.key === 'Tab') { // keep the keyboard inside the dialog
      const f = [...ov.querySelectorAll('button,input,textarea,select,summary,a[href]')].filter((x) => !x.disabled && x.offsetParent);
      const edge = e.shiftKey ? f[0] : f[f.length - 1];
      if (document.activeElement === edge || document.activeElement === ov.firstChild) { e.preventDefault(); (e.shiftKey ? f[f.length - 1] : f[0]).focus(); }
    }
  });
  document.body.append(ov);
  (ov.querySelector('.modal input:not([readonly]):not([type=checkbox]):not([type=radio]),.modal textarea,.modal select') || ov.firstChild).focus();
  return close;
}
// Asks before something that can't simply be undone. `type` makes people type a word first.
function confirmBox(title, text, okLabel, onOk, type) {
  const word = type ? h('input', { class: 'mono', autocomplete: 'off', oninput: () => { ok.disabled = word.value.trim() !== type; } }) : null;
  const ok = btn(okLabel, async () => { await onOk(); close(); }, 'primary danger-solid', null, { disabled: !!type });
  const close = modal(title, h('div', null, h('p', { class: 'muted' }, text), word ? field(`Type ${type} to confirm`, word) : null), (c) => [h('button', { type: 'button', onclick: c }, 'Cancel'), ok]);
  return close;
}
// Shows something that can only be seen once.
const secretBox = (title, text, value, more) => modal(title, h('div', null, h('p', { class: 'muted' }, text), h('pre', { class: 'once' }, value), more || null),
  (close) => [btn('Copy', () => copy(value), '', 'copy'), h('button', { type: 'button', class: 'primary', onclick: close }, 'Done')]);

// ---------- roles ----------
const rolesList = ['guest', 'viewer', 'member', 'admin', 'owner'];
const rank = (r) => rolesList.indexOf(r) + 1;
const ROLE_HELP = {
  guest: 'Sees only the projects they are added to', viewer: 'Reads dev', member: 'Changes dev and stage', admin: 'Everything, main included', owner: 'Everything, and manages owners and the organization',
};
const orgOf = (slug) => S.me?.orgs.find((o) => o.slug === slug) || {};
const orgRole = (slug) => orgOf(slug).role || 'viewer';
const isOrgAdmin = (slug) => rank(orgRole(slug)) >= rank('admin');
const levelText = { write: 'change', 'read and propose': 'read, propose', propose: 'propose', read: 'read', none: '—' };

// ---------- parts of a page ----------
// The top of a page: a round icon, the title, one line about it, and what you can do.
const pageHead = (ic, title, sub, actions) => h('div', { class: 'head' }, ic ? h('span', { class: 'badge' }, icon(ic)) : null, h('div', { class: 'grow' }, h('h1', null, title), sub ? h('p', { class: 'muted' }, sub) : null), actions ? h('div', { class: 'row' }, actions) : null);
// What kind of value a name stands for. It only picks a picture.
function kindOf(key, value) {
  const k = key.toUpperCase(), v = value || '';
  if (/DATABASE|REDIS|MONGO|POSTGRES|MYSQL|SQLITE|^DB_|_DB$|^PG/.test(k)) return 'db';
  if (/STRIPE|RAZORPAY|PAYPAL|PAYMENT|BILLING/.test(k)) return 'card';
  if (/SMTP|MAIL|SENDGRID|RESEND|BREVO/.test(k)) return 'mail';
  if (/SENTRY|LOG|DEBUG|TRACE/.test(k)) return 'bug';
  if (/OPENAI|ANTHROPIC|CLAUDE|GEMINI|LLM|MODEL/.test(k)) return 'bot';
  if (/SECRET|TOKEN|PASS|PWD|PRIVATE|CREDENTIAL|SALT|KEY/.test(k)) return 'key';
  if (/URL|URI|HOST|DOMAIN|ORIGIN|ENDPOINT|WEBHOOK/.test(k)) return 'globe';
  if (/^(true|false|on|off|yes|no)$/i.test(v) || /^(FEATURE|ENABLE|DISABLE|USE)_|_ENABLED$/.test(k)) return 'toggle';
  if (/^-?\d+(\.\d+)?$/.test(v) || /PORT|LIMIT|COUNT|TIMEOUT|SIZE/.test(k)) return 'hash';
  return 'text';
}
// Dev is the painter at work, stage the full workshop, main the gallery where everybody can see it.
const picture = (slug, i) => (/^(dev|local)/.test(slug) ? 'dev' : /^(main|prod|live)/.test(slug) ? 'main' : /^(stag|test|preview|qa|uat)/.test(slug) ? 'stage' : ['dev', 'stage', 'main'][i % 3]) + '.webp';

function newOrgModal() {
  const name = h('input', { placeholder: 'Acme Inc', maxlength: 60 });
  modal('New organization', h('div', null, h('p', { class: 'muted small' }, 'An organization holds projects and the people who work on them. Hobby projects can stay in your personal workspace.'), field('Name', name)),
    (close) => [h('button', { type: 'button', onclick: close }, 'Cancel'), btn('Create', async () => {
      const o = await api('POST', '/orgs', { name: name.value }); close(); await loadMe(); go('/o/' + o.slug);
    }, 'primary')]);
}

async function loadMe() { S.me = await api('GET', '/me'); }

// Pages that an organization's rules keep closed say how to open them.
function blocked(e, org) {
  const name = orgOf(org).name || 'This organization';
  const next = { need_2fa: S.me?.two_factor
    ? ['Sign in again with your code', `${name} asks for two-factor. You have it, but this sign-in didn’t use it.`, btn('Sign in again', () => signOut(location.hash), 'primary')]
    : ['Turn on two-factor first', `${name} asks everybody for two-factor. It takes a minute and needs an authenticator app on your phone.`, linkBtn('/account', 'Set it up', 'shield', 'primary')],
  need_sso: ['Sign in with ' + (S.cfg.sso?.name || 'single sign-on'), `${name} only lets people in who signed in with ${S.cfg.sso?.name || 'single sign-on'}.`, S.cfg.sso ? btn('Continue with ' + S.cfg.sso.name, () => { sessionStorage.setItem('envx.next', location.hash.slice(1)); location.href = '/api/auth/sso/start'; }, 'primary') : null],
  session_old: ['Please sign in again', e.message, btn('Sign in again', () => signOut(location.hash), 'primary')],
  ip: ['Not from this network', e.message + ' Connect to the company network or VPN and try again.', btn('Try again', () => route(), 'primary')] }[e.why];
  return next ? h('div', { class: 'blank' }, h('h1', null, next[0]), h('p', null, next[1]), next[2]) : h('div', { class: 'blank' }, h('h1', null, e.status === 404 ? 'Not found' : e.status === 403 ? 'You can’t open this' : 'That didn’t work'), h('p', null, e.message), h('a', { class: 'btn', href: '#/' }, 'Go home'));
}
async function signOut(back) {
  await api('POST', '/auth/logout'); S.me = null;
  if (back) sessionStorage.setItem('envx.next', back.replace(/^#/, ''));
  go('/login');
}
