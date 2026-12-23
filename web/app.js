'use strict';
/* Which page to show. Loaded last, after all pages are defined. */

async function route() {
  S.page = (S.page || 0) + 1;
  document.querySelectorAll('.overlay').forEach((o) => o.remove()); // a dialog belongs to the page it was opened on
  let org = null;
  try {
    if (!S.cfg) S.cfg = await api('GET', '/config');
    const raw = location.hash.replace(/^#/, '') || '/';
    const [path, qs] = raw.split('?');
    const query = new URLSearchParams(qs || '');
    const seg = path.split('/').filter(Boolean).map(decodeURIComponent);

    if (seg[0] === 'login') { if (S.cfg.first_run) return go('/signup'); return await pageLogin(query); }
    if (seg[0] === 'signup') { if (!S.me) await loadMe().catch(() => {}); return S.me ? go('/') : await pageSignup(null, query); }
    if (seg[0] === 'forgot') return pageForgot();
    if (seg[0] === 'reset') return pageReset(seg[1] || '');
    if (seg[0] === 'join') { if (!S.me) await loadMe().catch(() => {}); return await pageSignup(seg[1]); }

    if (!S.me) { try { await loadMe(); } catch {
      if (S.cfg.first_run) return go('/signup');
      if (seg.length) sessionStorage.setItem('envx.next', raw); // come back here after signing in
      return go('/login');
    } }
    if (!seg.length) {
      const next = sessionStorage.getItem('envx.next');
      if (next) { sessionStorage.removeItem('envx.next'); return go(next); }
      const last = localStorage.getItem('envx.org'), o = S.me.orgs.find((x) => x.slug === last) || S.me.orgs.find((x) => !x.personal) || S.me.orgs[0]; // a new colleague starts with the company
      return o ? go('/o/' + o.slug) : go('/account');
    }
    if (seg[0] === 'account') return await pageAccount(query);
    if (seg[0] === 'connect') return await pageConnectApp(query);
    if (seg[0] === 'cli') return await pageCliApprove(query);
    if (seg[0] === 'server') return await pageServer(seg[1] || '');
    if (seg[0] === 'o' && seg[1]) {
      org = seg[1]; if (orgOf(org).slug) localStorage.setItem('envx.org', org);
      if (seg[2] === 'inbox') return await pageInbox(org);
      if (seg[2] === 'people') return isOrgAdmin(org) ? go(`/o/${org}/admin/people`) : await pagePeople(org);
      if (seg[2] === 'admin') return await pageConsole(org, seg[3] || '', seg[4] || '', query);
      if (seg[2] === 'members') return go(`/o/${org}/people`); // links from before 0.3
      if (seg[2] === 'audit') return go(`/o/${org}/admin/activity`);
      if (seg[2] === 'p' && seg[3]) return await pageProject(org, seg[3], seg[4] || '', query);
      return await pageOrg(org);
    }
    mount(layout(null, h('div', { class: 'blank main' }, h('h1', null, 'Not found'), h('p', null, 'This page doesn’t exist.'), h('a', { class: 'btn', href: '#/' }, 'Go home'))));
  } catch (e) {
    if (e.message !== 'Please sign in') mount(S.me ? layout(org, blocked(e, org)) : h('div', { class: 'narrow err' }, e.message));
  }
}

window.addEventListener('hashchange', route);
window.addEventListener('keydown', (e) => { // "/" jumps to the search box
  const f = document.getElementById('find');
  if (e.key === '/' && f && !e.target.matches('input,textarea,select') && !document.querySelector('.overlay')) { e.preventDefault(); f.focus(); }
});
route();
if ('serviceWorker' in navigator && location.protocol.startsWith('http')) navigator.serviceWorker.register('sw.js').catch(() => {});
