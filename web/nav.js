'use strict';
/* The frame around every page: the sidebar on a computer, the dock and the menu on a phone, and the quick search. */

// One list of pages feeds the sidebar, the phone's menu and the search.
function navGroups(org) {
  const o = orgOf(org), at = '/o/' + org, out = [];
  if (o.slug) {
    const admin = isOrgAdmin(org), of = (k) => [k ? `${at}/admin/${k}` : at + '/admin'];
    out.push(['', [[at, 'Projects', 'home'], o.personal ? null : [at + '/inbox', 'Inbox', 'inbox'], admin ? [...of(''), 'Overview', 'chart'] : o.personal ? null : [at + '/people', 'People', 'people'], admin ? [...of('activity'), 'Activity', 'activity'] : null].filter(Boolean)]);
    if (admin) for (const [title, items] of CONSOLE) {
      const l = items.filter(([k]) => !o.personal || PERSONAL.includes(k)).map(([k, t, ic]) => [...of(k), t, ic]);
      if (l.length) out.push([title, l]);
    }
  }
  if (S.me.server_admin) out.push(['Server', SERVER.map(([k, t, ic]) => ['/server' + (k ? '/' + k : ''), t, ic])]);
  return out;
}
const herePath = () => decodeURIComponent((location.hash.replace(/^#/, '') || '/').split('?')[0]).replace(/\/$/, '');
function activePath(groups) { // the longest one that this page is under
  const here = herePath();
  return groups.flatMap(([, l]) => l.map(([p]) => p)).filter((p) => here === p || here.startsWith(p + '/')).sort((a, b) => b.length - a.length)[0];
}
const initials = (s) => (s || '?').split(/[\s@._-]+/).filter(Boolean).slice(0, 2).map((x) => x[0]).join('').toUpperCase();
const avatar = (name, cls) => h('span', { class: 'avatar' + (cls ? ' ' + cls : ''), 'aria-hidden': 'true' }, initials(name));

function navLinks(groups, active, all) {
  const link = ([p, t, ic]) => h('a', { href: '#' + p, class: 'nav' + (p === active ? ' on' : '') + (ic === 'inbox' ? ' inbox-link' : ''), 'aria-current': p === active ? 'page' : null }, h('span', { class: 'dot' }, icon(ic)), h('span', { class: 'grow' }, t));
  return groups.map(([title, items]) => {
    if (!title) return h('div', { class: 'nav-group' }, items.map(link));
    const on = items.some(([p]) => p === active);
    if (all) return h('div', { class: 'nav-group' }, h('p', { class: 'nav-title' }, title), items.map(link));
    return h('details', { class: 'nav-group', name: 'nav', open: on }, // the browser keeps one of them open at a time
      h('summary', { class: 'nav-title' }, title, icon('chevron')), items.map(link));
  });
}

function orgPicker(org) {
  return h('label', { class: 'orgs' }, avatar(orgOf(org).name, 'square'), h('span', { class: 'sr' }, 'Organization'), h('select', { onchange: (e) => {
    if (e.target.value === '__new') { e.target.value = org || ''; newOrgModal(); } else go('/o/' + e.target.value);
  } }, org ? null : h('option', { value: '', selected: true }, 'Choose…'), S.me.orgs.map((o) => h('option', { value: o.slug, selected: o.slug === org }, o.name)), h('option', { value: '__new' }, 'New organization…')));
}
function themeButton(cls) {
  const b = h('button', { type: 'button', class: 'theme ' + (cls || ''), onclick: () => { theme(theme().light ? 'dark' : 'light'); document.querySelectorAll('.theme,.theme-choice').forEach((x) => x.draw()); } });
  b.draw = () => { const l = theme().light; b.replaceChildren(h('span', { class: 'dot' }, icon(l ? 'moon' : 'sun')), h('span', { class: 'grow' }, l ? 'Dark theme' : 'Light theme')); };
  b.draw(); return b;
}
const helpLink = () => { const on = herePath() === '/help'; return h('a', { href: '#/help', class: 'nav' + (on ? ' on' : ''), 'aria-current': on ? 'page' : null }, h('span', { class: 'dot' }, icon('help')), h('span', { class: 'grow' }, 'Help')); };
const markEl = () => h('a', { class: 'brand', href: '#/', 'aria-label': 'envx, home' }, h('span', { class: 'mark' }, 'env/x'));

function layout(org, ...content) {
  if (!orgOf(org).slug) { const last = localStorage.getItem('envx.org'); org = orgOf(last).slug || S.me.orgs[0]?.slug || null; } // your account and the server keep the organization you were in
  const groups = navGroups(org), active = activePath(groups), o = orgOf(org), team = o.slug && !o.personal, name = S.me.user.name || S.me.user.email;
  const scroll = h('nav', { class: 'nav-list', 'aria-label': 'Main', onscroll: () => { S.navTop = scroll.scrollTop; } }, navLinks(groups, active));
  const onAccount = herePath() === '/account';
  const dock = [[`/o/${org}`, 'Projects', 'home'], team ? [`/o/${org}/inbox`, 'Inbox', 'inbox'] : null, isOrgAdmin(org) ? [`/o/${org}/admin`, 'Overview', 'chart'] : team ? [`/o/${org}/people`, 'People', 'people'] : null].filter((x) => x && o.slug);
  const page = h('div', { class: 'app' },
    h('a', { class: 'skip', href: '#main', onclick: (e) => { e.preventDefault(); document.getElementById('main').focus(); } }, 'Skip to the page'),
    h('aside', { class: 'sidebar' }, h('div', { class: 'row side-top' }, markEl()), orgPicker(org),
      h('button', { type: 'button', class: 'finder', onclick: openSearch }, icon('search'), h('span', { class: 'grow' }, 'Search'), h('kbd', null, /Mac|iPhone|iPad/.test(navigator.platform) ? '⌘K' : 'Ctrl K')),
      scroll, h('div', { class: 'side-foot' }, helpLink(), themeButton('nav'), h('a', { href: '#/account', class: 'me' + (onAccount ? ' on' : ''), 'aria-current': onAccount ? 'page' : null }, avatar(name), h('span', { class: 'grow' }, h('b', null, name), h('span', null, 'Your account'))))),
    h('header', { class: 'top' }, markEl(), orgPicker(org), h('a', { href: '#/account', class: 'to-me', 'aria-label': 'Your account' }, avatar(name))),
    h('main', { class: 'sheet', id: 'main', tabindex: '-1' }, ...content),
    h('nav', { class: 'dock', 'aria-label': 'Quick' }, dock.map(([p, t, ic]) => h('a', { href: '#' + p, class: (p === active ? 'on' : '') + (ic === 'inbox' ? ' inbox-link' : ''), 'aria-label': t, 'aria-current': p === active ? 'page' : null }, icon(ic), h('span', null, t))),
      h('button', { type: 'button', 'aria-label': 'Search', onclick: openSearch }, icon('search')),
      h('button', { type: 'button', class: dock.some(([p]) => p === active) ? '' : 'on', 'aria-label': 'Menu', onclick: () => menuSheet(groups, active) }, icon('menu'), h('span', null, 'Menu'))));
  queueMicrotask(() => { scroll.scrollTop = S.navTop || 0; scroll.querySelector('.on')?.scrollIntoView({ block: 'nearest' }); if (team) countInbox(org); });
  return page;
}
function menuSheet(groups, active) {
  const close = modal('Menu', h('div', { class: 'menu-sheet', onclick: (e) => { if (e.target.closest('a')) close(); } }, navLinks(groups, active, true),
    h('div', { class: 'nav-group' }, h('p', { class: 'nav-title' }, 'You'), h('a', { href: '#/account', class: 'nav' }, h('span', { class: 'dot' }, icon('user')), h('span', { class: 'grow' }, 'Your account')), helpLink(), themeButton('nav'),
      h('button', { type: 'button', class: 'nav', onclick: () => { close(); signOut().catch(fail); } }, h('span', { class: 'dot' }, icon('exit')), h('span', { class: 'grow' }, 'Sign out')))));
  paintInbox();
}
// The number on the inbox. It is only a hint, so it is asked for at most twice a minute.
async function countInbox(org, fresh) {
  if (fresh || S.inbox.org !== org || Date.now() - S.inbox.at > 30000) {
    S.inbox = { org, n: S.inbox.org === org ? S.inbox.n : 0, at: Date.now() };
    try { S.inbox.n = (await api('GET', `/orgs/${enc(org)}/inbox`)).todo; } catch { return; }
  }
  paintInbox();
}
function paintInbox() {
  document.querySelectorAll('.inbox-link').forEach((a) => {
    a.querySelector('.count')?.remove();
    if (S.inbox.n) { a.append(h('span', { class: 'count' }, S.inbox.n)); a.setAttribute('aria-label', `Inbox, ${S.inbox.n} waiting for you`); } else a.setAttribute('aria-label', 'Inbox');
  });
}

// ---------- quick search: every page, project and common action, from the keyboard ----------
async function openSearch() {
  if (!S.me || document.querySelector('.search-box')) return;
  document.querySelectorAll('.overlay').forEach((x) => x.remove());
  const last = localStorage.getItem('envx.org'), org = orgOf(last).slug || S.me.orgs[0]?.slug, o = orgOf(org);
  const items = navGroups(org).flatMap(([g, l]) => l.map(([p, t, ic]) => ({ t, sub: g || o.name, ic, run: () => go(p) })));
  items.push({ t: 'Your account', sub: 'You', ic: 'user', run: () => go('/account') }, { t: 'Sign in a terminal', sub: 'You', ic: 'terminal', run: () => go('/cli') }, { t: 'Help and guides', sub: 'Help', ic: 'help', run: () => go('/help') }, { t: 'Report a problem or suggest a feature', sub: 'Help', ic: 'bulb', run: () => go('/help') },
    { t: theme().light ? 'Use the dark theme' : 'Use the light theme', sub: 'You', ic: theme().light ? 'moon' : 'sun', run: () => document.querySelector('.theme')?.click() },
    ...S.me.orgs.filter((x) => x.slug !== org).map((x) => ({ t: 'Switch to ' + x.name, sub: 'Organizations', ic: 'layers', run: () => go('/o/' + x.slug) })), { t: 'New organization', sub: 'Organizations', ic: 'plus', run: newOrgModal });
  let shown = [], at = 0;
  const box = h('input', { type: 'text', role: 'combobox', 'aria-expanded': 'true', 'aria-controls': 'found', 'aria-autocomplete': 'list', placeholder: 'Find a page, a project or an action', 'aria-label': 'Search', autocomplete: 'off', spellcheck: 'false', oninput: () => { at = 0; draw(); } });
  const list = h('div', { id: 'found', role: 'listbox', 'aria-label': 'Results' });
  const take = (i) => { const x = shown[i]; if (!x) return; close(); x.run(); };
  const mark = () => { [...list.querySelectorAll('[role=option]')].forEach((e, i) => { e.setAttribute('aria-selected', String(i === at)); if (i === at) { box.setAttribute('aria-activedescendant', e.id); e.scrollIntoView({ block: 'nearest' }); } }); };
  const draw = () => {
    const words = box.value.trim().toLowerCase().split(/\s+/).filter(Boolean), text = (x) => (x.t + ' ' + x.sub).toLowerCase();
    shown = items.filter((x) => words.every((w) => text(x).includes(w)));
    if (words.length) shown.sort((a, b) => b.t.toLowerCase().startsWith(words[0]) - a.t.toLowerCase().startsWith(words[0]));
    list.replaceChildren(...shown.map((x, i) => h('div', { role: 'option', id: 'hit' + i, class: 'hit', onclick: () => take(i), onmousemove: () => { if (at !== i) { at = i; mark(); } } }, h('span', { class: 'dot' }, icon(x.ic)), h('span', { class: 'grow' }, x.t), h('span', { class: 'muted small' }, x.sub))));
    if (!shown.length) { box.removeAttribute('aria-activedescendant'); list.replaceChildren(h('div', { class: 'nohit' }, drawing('lens'), h('b', null, 'Nothing matches'), h('p', { class: 'muted' }, 'Try the name of a page, a project or an action.'))); }
    mark();
  };
  const close = modal('Search', h('div', { class: 'search-box' }, h('div', { class: 'search-in' }, icon('search'), box), list));
  box.addEventListener('keydown', (e) => {
    const n = { ArrowDown: at + 1, ArrowUp: at - 1 }[e.key];
    if (n !== undefined) { e.preventDefault(); at = (n + shown.length) % (shown.length || 1); mark(); }
    if (e.key === 'Enter') { e.preventDefault(); e.stopPropagation(); take(at); }
  });
  draw();
  if (o.slug) try { // projects come a moment later, on top
    const { projects } = await api('GET', `/orgs/${enc(org)}/projects`);
    items.unshift(...projects.map((p) => ({ t: p.name, sub: 'Project', ic: 'folder', run: () => go(`/o/${org}/p/${p.slug}`) }))); if (box.isConnected) draw();
  } catch { /* the pages still work */ }
}
window.addEventListener('keydown', (e) => { if ((e.ctrlKey || e.metaKey) && !e.shiftKey && !e.altKey && e.key.toLowerCase() === 'k' && S.me) { e.preventDefault(); openSearch(); } });
