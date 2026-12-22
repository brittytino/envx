'use strict';
/* envx web UI — vanilla JS, no build step. All DOM is built with textContent (no innerHTML) so values can never inject markup. */

const $app = document.getElementById('app');
const S = { me: null, cfg: null };

// ---------- helpers ----------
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
const mount = (...nodes) => { $app.replaceChildren(...nodes); window.scrollTo(0, 0); };
const go = (path) => { location.hash = '#' + path; };
const enc = encodeURIComponent;

async function api(method, path, body) {
  const opt = { method, headers: { 'X-Requested-With': 'envx' }, credentials: 'same-origin' };
  if (body !== undefined) { opt.headers['Content-Type'] = 'application/json'; opt.body = JSON.stringify(body); }
  const r = await fetch('/api' + path, opt);
  const text = await r.text();
  let data; try { data = JSON.parse(text); } catch { data = text; }
  if (r.status === 401 && !path.startsWith('/auth/')) {
    S.me = null;
    if (path !== '/me') go('/login'); // the /me probe fails quietly; callers decide where to go
    throw new Error('Please sign in');
  }
  if (!r.ok) { const e = new Error((data && data.error) || r.statusText); e.otp = !!(data && data.otp_required); throw e; }
  return data;
}

function toast(msg, bad) {
  const t = h('div', { class: 'toast' + (bad ? ' bad' : '') }, msg);
  document.getElementById('toasts').append(t);
  setTimeout(() => t.remove(), bad ? 5000 : 2200);
}
const fail = (e) => toast(e.message || String(e), true);

async function copy(text, label) {
  try { await navigator.clipboard.writeText(text); }
  catch {
    const ta = h('textarea', { value: text }); document.body.append(ta); ta.select();
    try { document.execCommand('copy'); } finally { ta.remove(); }
  }
  toast((label || 'Copied') + ' ✓');
}

function ago(ts) {
  if (!ts) return 'never';
  const s = Math.max(0, Date.now() / 1000 - ts);
  if (s < 60) return 'just now';
  if (s < 3600) return Math.floor(s / 60) + 'm ago';
  if (s < 86400) return Math.floor(s / 3600) + 'h ago';
  if (s < 86400 * 30) return Math.floor(s / 86400) + 'd ago';
  return new Date(ts * 1000).toLocaleDateString();
}

function modal(title, body, actions) {
  const close = () => ov.remove();
  const ov = h('div', { class: 'overlay', onclick: (e) => { if (e.target === ov) close(); } },
    h('div', { class: 'modal', role: 'dialog', 'aria-label': title },
      h('h2', null, title), body,
      actions ? h('div', { class: 'actions' }, actions(close)) : null));
  document.body.append(ov);
  const first = ov.querySelector('input,textarea,select'); if (first) first.focus();
  return close;
}

function confirmBox(title, text, okLabel, onOk) {
  modal(title, h('p', { class: 'muted' }, text), (close) => [
    h('button', { onclick: close }, 'Cancel'),
    h('button', { class: 'primary danger-solid', onclick: async () => { close(); await onOk(); } }, okLabel),
  ]);
}

const rolesList = ['viewer', 'member', 'admin', 'owner'];
const rank = (r) => rolesList.indexOf(r) + 1;
const orgRole = (slug) => (S.me?.orgs.find((o) => o.slug === slug) || {}).role || 'viewer';

// ---------- layout ----------
function layout(org, ...content) {
  const sel = h('select', { 'aria-label': 'Organization', onchange: (e) => {
    if (e.target.value === '__new') { e.target.value = org || ''; newOrgModal(); } else go('/o/' + e.target.value);
  } },
    S.me.orgs.map((o) => h('option', { value: o.slug, selected: o.slug === org }, (o.personal ? '👤 ' : '') + o.name)),
    h('option', { value: '__new' }, '＋ New organization'));
  return h('div', null,
    h('header', { class: 'top' },
      h('a', { class: 'brand', href: '#/' }, h('img', { src: 'icon.svg', alt: '' }), 'envx'),
      sel, h('span', { class: 'spacer' }),
      h('a', { href: '#/account', class: 'btn sm ghost', title: S.me.user.email }, '⚙ Account')),
    h('main', { class: 'wrap' }, ...content));
}

function newOrgModal() {
  const name = h('input', { placeholder: 'Acme Inc', maxlength: 60 });
  modal('New organization', h('div', null, h('p', { class: 'muted small' }, 'Organizations hold projects and teammates. Use your personal workspace for hobby projects.'), h('label', null, 'Name'), name),
    (close) => [h('button', { onclick: close }, 'Cancel'), h('button', { class: 'primary', onclick: async () => {
      try { const o = await api('POST', '/orgs', { name: name.value }); close(); await loadMe(); go('/o/' + o.slug); } catch (e) { fail(e); }
    } }, 'Create')]);
}

async function loadMe() { S.me = await api('GET', '/me'); }

// ---------- auth pages ----------
function authCard(title, sub, fields, submitLabel, onSubmit, footer, extra) {
  const err = h('div', { class: 'err' });
  const form = h('form', { onsubmit: async (e) => {
    e.preventDefault(); err.textContent = '';
    const btn = form.querySelector('button.primary'); btn.disabled = true;
    try { await onSubmit(); } catch (x) { err.textContent = x.message; } finally { btn.disabled = false; }
  } }, fields, err, h('button', { class: 'primary', type: 'submit', style: 'width:100%' }, submitLabel));
  return h('div', { class: 'narrow card' },
    h('div', { class: 'row' }, h('img', { src: 'icon.svg', width: 28, height: 28, alt: '' }), h('h1', null, title)),
    h('p', { class: 'muted' }, sub), extra || null, form, h('p', { class: 'small muted' }, footer));
}

function githubButton(invite) {
  if (!S.cfg.github) return null;
  return h('div', { class: 'stack', style: 'margin:.9rem 0' },
    h('button', { type: 'button', style: 'width:100%', onclick: () => { const i = typeof invite === 'function' ? invite() : invite; location.href = '/api/auth/github/start' + (i ? '?invite=' + enc(i) : ''); } }, 'Continue with GitHub'),
    h('div', { class: 'muted small', style: 'text-align:center' }, 'or use your email'));
}

async function pageLogin(query) {
  const email = h('input', { type: 'email', autocomplete: 'username', required: true });
  const pass = h('input', { type: 'password', autocomplete: 'current-password', required: true });
  const otp = h('input', { class: 'mono', autocomplete: 'one-time-code', placeholder: '123456 or a recovery code' });
  const otpBox = h('div', { hidden: true }, h('label', null, 'Two-factor code'), otp);
  const wrapFields = h('div', null, h('label', null, 'Email'), email, h('label', null, 'Password'), pass, otpBox);
  const flash = query && query.get('error') ? h('div', { class: 'err', style: 'margin:.5rem 0' }, query.get('error')) : null;
  mount(authCard('Sign in', 'Welcome back.', wrapFields, 'Sign in', async () => {
    try { await api('POST', '/auth/login', { email: email.value, password: pass.value, otp: otp.value }); }
    catch (e) { if (e.otp) { otpBox.hidden = false; otp.focus(); } throw e; }
    await loadMe(); go(sessionStorage.getItem('envx.next') || '/');
    sessionStorage.removeItem('envx.next');
  }, h('span', null, S.cfg.email ? h('a', { href: '#/forgot' }, 'Forgot password?') : null, S.cfg.email ? ' · ' : null, S.cfg.signup === 'open' ? h('span', null, 'No account? ', h('a', { href: '#/signup' }, 'Create one')) : 'Accounts are created by invitation.'), h('div', null, flash, githubButton(null))));
}

function pageForgot() {
  const email = h('input', { type: 'email', autocomplete: 'username', required: true });
  mount(authCard('Reset password', 'We will e-mail you a link.', h('div', null, h('label', null, 'Email'), email), 'Send link', async () => {
    await api('POST', '/auth/forgot', { email: email.value });
    mount(h('div', { class: 'narrow card' }, h('h1', null, 'Check your inbox'), h('p', null, 'If that address has an account, a reset link is on its way. It works for one hour.'), h('a', { class: 'btn', href: '#/login' }, 'Back to sign in')));
  }, h('a', { href: '#/login' }, 'Back to sign in')));
}

function pageReset(token) {
  const pass = h('input', { type: 'password', autocomplete: 'new-password', required: true, minlength: 10, placeholder: 'At least 10 characters' });
  mount(authCard('Choose a new password', 'This signs you out on every device.', h('div', null, h('label', null, 'New password'), pass), 'Save password', async () => {
    await api('POST', '/auth/reset', { token, password: pass.value });
    S.me = null; toast('Password changed. Sign in with it now.'); go('/login');
  }, h('a', { href: '#/login' }, 'Back to sign in')));
}

async function pageSignup(inviteToken, query) {
  let invite = null;
  if (inviteToken) { try { invite = await api('GET', '/invites/' + enc(inviteToken)); } catch (e) { return mount(h('div', { class: 'narrow card' }, h('h1', null, 'Invite problem'), h('p', null, e.message))); } }
  if (invite && S.me) { // already signed in: just accept
    try { const r = await api('POST', '/invites/' + enc(inviteToken) + '/accept'); await loadMe(); toast('Joined ' + invite.org); return go('/o/' + r.org); } catch (e) { fail(e); }
  }
  if (invite && invite.has_account) {
    sessionStorage.setItem('envx.next', '/join/' + inviteToken);
    return mount(h('div', { class: 'narrow card' }, h('h1', null, 'Join ' + invite.org), h('p', null, 'You already have an account for ', h('b', null, invite.email), '. Sign in to accept.'), h('a', { class: 'btn primary', href: '#/login' }, 'Sign in')));
  }
  const first = S.cfg.first_run;
  if (!invite && !first && S.cfg.signup !== 'open') return go('/login');
  const name = h('input', { autocomplete: 'name', placeholder: 'Your name' });
  const email = h('input', { type: 'email', autocomplete: 'username', required: true, value: invite ? invite.email : '', readOnly: !!invite });
  const pass = h('input', { type: 'password', autocomplete: 'new-password', required: true, minlength: 10, placeholder: 'At least 10 characters' });
  const code = first && S.cfg.setup_code ? h('input', { class: 'mono', required: true, autocomplete: 'off', value: (query && query.get('code')) || '' }) : null;
  const fields = h('div', null, code ? [h('label', null, 'Setup code (from the server operator)'), code] : null, h('label', null, 'Name'), name, h('label', null, 'Email'), email, h('label', null, 'Password'), pass);
  const title = first ? 'Set up envx' : invite ? 'Join ' + invite.org : 'Create account';
  const sub = first ? 'Create the first account — it becomes the administrator of this server.' : invite ? 'You were invited as ' + invite.role + '.' : 'Free and open source.';
  mount(authCard(title, sub, fields, 'Create account', async () => {
    await api('POST', '/auth/signup', { name: name.value, email: email.value, password: pass.value, invite: code ? code.value.trim() : inviteToken || '' });
    await loadMe(); S.cfg.first_run = false;
    go(invite ? '/' : '/');
  }, h('span', null, 'Already have an account? ', h('a', { href: '#/login' }, 'Sign in')), githubButton(() => (code ? code.value.trim() : inviteToken))));
}

// ---------- organization home ----------
async function pageOrg(org) {
  if (!S.me.orgs.some((o) => o.slug === org)) return mount(layout(null, h('div', { class: 'empty' }, 'Organization not found.')));
  const [{ projects }] = await Promise.all([api('GET', `/orgs/${enc(org)}/projects`)]);
  const role = orgRole(org);
  const me = S.me.orgs.find((o) => o.slug === org);
  const head = h('div', { class: 'row' },
    h('h1', { class: 'grow' }, me.name, ' ', me.personal ? h('span', { class: 'pill gray' }, 'personal') : null),
    me.personal ? null : h('a', { class: 'btn sm', href: `#/o/${org}/members` }, '👥 Members'),
    rank(role) >= rank('admin') ? h('a', { class: 'btn sm', href: `#/o/${org}/audit` }, '🧾 Audit log') : null,
    rank(role) >= rank('member') ? h('button', { class: 'primary', onclick: () => newProjectModal(org) }, '＋ New project') : null);
  const body = projects.length
    ? h('div', { class: 'grid' }, projects.map((p) => h('a', { class: 'card', href: `#/o/${org}/p/${p.slug}` },
        h('h2', null, p.name), h('div', { class: 'muted small' }, p.repo_url || 'no repository linked'),
        h('div', { class: 'row', style: 'margin-top:.6rem' },
          h('span', { class: 'pill' }, p.variables + ' variables'),
          p.services ? h('span', { class: 'pill gray' }, p.services + ' services') : null))))
    : h('div', { class: 'card empty' }, h('h2', null, 'No projects yet'),
        h('p', null, 'A project is usually one git repo. Create one here, or from your terminal:'),
        h('pre', null, 'envx login\ncd your-repo\nenvx init --create --scan   # imports every .env it finds'));
  mount(layout(org, head, h('div', { style: 'height:.8rem' }), body));
}

function newProjectModal(org) {
  const name = h('input', { placeholder: 'shop', maxlength: 60 });
  const repo = h('input', { placeholder: 'https://github.com/acme/shop (optional)' });
  const svcs = h('textarea', { placeholder: 'api: apps/api\nweb: apps/web\nworker: services/worker', style: 'min-height:90px' });
  modal('New project', h('div', null,
    h('label', null, 'Project name'), name,
    h('label', null, 'Repository URL'), repo,
    h('label', null, 'Services (monorepo, optional) — one "name: path" per line'), svcs,
    h('p', { class: 'muted small' }, 'Private repos are fine: envx never reads your code, and secrets never touch git.')),
  (close) => [h('button', { onclick: close }, 'Cancel'), h('button', { class: 'primary', onclick: async () => {
    const services = svcs.value.split('\n').map((l) => l.trim()).filter(Boolean).map((l) => {
      const [n, p] = l.split(':'); return { name: n.trim(), path: (p || n).trim() };
    });
    try { const p = await api('POST', `/orgs/${enc(org)}/projects`, { name: name.value, repo_url: repo.value, services }); close(); go(`/o/${org}/p/${p.slug}`); } catch (e) { fail(e); }
  } }, 'Create project')]);
}

// ---------- project: variables ----------
function projectHead(org, proj, meta, active) {
  const tabs = [['', 'Variables'], ['compare', 'Compare'], ['changes', 'Changes'], ['settings', 'Settings']];
  return [
    h('div', { class: 'small muted' }, h('a', { href: `#/o/${org}` }, meta.org.name), ' / '),
    h('h1', null, meta.project.name),
    h('div', { class: 'subnav' }, tabs.map(([k, label]) =>
      h('a', { href: `#/o/${org}/p/${proj}` + (k ? '/' + k : ''), class: active === k ? 'on' : '' }, label))),
  ];
}

async function pageProject(org, proj, tab, query) {
  const meta = await api('GET', `/orgs/${enc(org)}/projects/${enc(proj)}`);
  if (tab === 'settings') return pageSettings(org, proj, meta);
  if (tab === 'changes') return pageChanges(org, proj, meta);
  if (tab === 'compare') return pageCompare(org, proj, meta, query);
  const envs = meta.envs;
  let env = query.get('env') || (envs.find((e) => e.can_read) || envs[0]).slug;
  const svc = query.get('svc') || '';
  const curEnv = envs.find((e) => e.slug === env) || envs[0];
  const nav = (e, s) => go(`/o/${org}/p/${proj}?env=${enc(e)}&svc=${enc(s)}`);

  const envTabs = h('div', { class: 'tabs' }, envs.map((e) => h('button', {
    class: 'tab' + (e.slug === curEnv.slug ? ' on' : '') + (e.can_read ? '' : ' lock'), onclick: () => nav(e.slug, svc),
  }, e.can_read ? '' : '🔒', e.name)));
  const svcSel = meta.services.length ? h('select', { 'aria-label': 'Service', onchange: (e) => nav(curEnv.slug, e.target.value) },
    h('option', { value: '' }, 'Shared (all services)'),
    meta.services.map((s) => h('option', { value: s.name, selected: s.name === svc }, s.name + (s.path ? '  ·  ' + s.path : '')))) : null;

  const list = h('div');
  const search = h('input', { type: 'search', placeholder: 'Filter variables…', 'aria-label': 'Filter', oninput: () => draw() });
  let items = [], canWrite = false;

  const base = `/orgs/${enc(org)}/projects/${enc(proj)}/secrets`;
  const saved = (r, msg) => toast(r && r.pending ? 'Sent for approval. A teammate has to approve it.' : msg);
  const scopeOf = (it) => (it.scope === 'shared' ? '' : it.scope);

  async function reload() {
    if (!curEnv.can_read) { list.replaceChildren(h('div', { class: 'card empty' }, '🔒 You need the ', h('b', null, curEnv.read_role), ' role to view ', curEnv.name, '.')); return; }
    try {
      const r = await api('GET', `${base}?env=${enc(curEnv.slug)}&service=${enc(svc)}&resolved=1`);
      items = r.secrets; canWrite = r.can_write; draw();
    } catch (e) { list.replaceChildren(h('div', { class: 'card empty err' }, e.message)); }
  }

  function draw() {
    const f = search.value.trim().toLowerCase();
    const shown = items.filter((i) => !f || i.key.toLowerCase().includes(f));
    if (!items.length) return list.replaceChildren(h('div', { class: 'card empty' }, h('h2', null, 'No variables yet'),
      h('p', null, canWrite ? 'Add your first variable or paste a whole .env file.' : 'Nothing here yet.')));
    list.replaceChildren(h('div', { class: 'vars' }, shown.map(row)));
  }

  function row(it) {
    const val = h('div', { class: 'v', title: 'Tap to reveal' }, '••••••••••');
    let open = false;
    const toggle = () => { open = !open; val.textContent = open ? it.value : '••••••••••'; val.classList.toggle('open', open); };
    val.onclick = toggle;
    const inherited = svc && it.scope === 'shared';
    return h('div', { class: 'var' },
      h('div', { class: 'k' }, it.key, ' ', svc ? h('span', { class: 'pill ' + (inherited ? 'gray' : '') }, inherited ? 'shared' : svc) : null),
      val,
      h('div', { class: 'acts' },
        h('button', { class: 'icon ghost sm', title: 'Reveal', onclick: toggle }, '👁'),
        h('button', { class: 'icon ghost sm', title: 'Copy value', onclick: () => copy(it.value, 'Value copied') }, '⧉'),
        canWrite && inherited ? h('button', { class: 'icon ghost sm', title: 'Override for ' + svc, onclick: () => editModal({ ...it, scope: svc }, true) }, '↳') : null,
        canWrite ? h('button', { class: 'icon ghost sm', title: 'Edit', onclick: () => editModal(it) }, '✎') : null,
        h('button', { class: 'icon ghost sm', title: 'History', onclick: () => historyModal(it) }, '↺')),
      h('div', { class: 'meta' }, `v${it.version} · ${it.updated_by || '—'} · ${ago(it.updated_at)}`));
  }

  function editModal(it, override) {
    const isNew = !it;
    const key = h('input', { value: it ? it.key : '', readOnly: !isNew, placeholder: 'DATABASE_URL', autocapitalize: 'characters', spellcheck: 'false', class: 'mono' });
    const value = h('textarea', { spellcheck: 'false', autocomplete: 'off' });
    value.value = it && !override ? it.value : (it ? it.value : '');
    const shared = h('input', { type: 'checkbox' });
    const scopeName = isNew ? (svc || '') : scopeOf(it);
    modal(isNew ? 'Add variable' : override ? 'Override ' + it.key + ' for ' + svc : 'Edit ' + it.key, h('div', null,
      h('label', null, 'Name'), key, h('label', null, 'Value'), value,
      isNew && svc ? h('label', { class: 'check' }, shared, 'Shared — available to every service in this environment') : null,
      h('p', { class: 'muted small' }, 'Tip: ${OTHER_NAME} inserts the value of another variable.'),
      curEnv.approval ? h('p', { class: 'small' }, '🛡 Changes here need a teammate\'s approval.') : null,
      h('p', { class: 'muted small' }, `Saving to ${curEnv.name} · ${(isNew && svc && shared.checked) ? 'shared' : (scopeName || 'shared')}`)),
    (close) => [
      !isNew && !override ? h('button', { class: 'danger', onclick: () => { close(); delVar(it); } }, 'Delete') : null,
      h('span', { class: 'spacer' }),
      h('button', { onclick: close }, 'Cancel'),
      h('button', { class: 'primary', onclick: async () => {
        const target = isNew ? (svc && !shared.checked ? svc : '') : scopeName;
        try {
          const r = await api('PUT', base, { env: curEnv.slug, service: target, set: { [key.value.trim()]: value.value } });
          close(); saved(r, 'Saved'); reload();
        } catch (e) { fail(e); }
      } }, 'Save')]);
  }

  function delVar(it) {
    confirmBox('Delete ' + it.key + '?', `This removes it from ${curEnv.name} (${it.scope}). You can restore it from history.`, 'Delete', async () => {
      try { saved(await api('PUT', base, { env: curEnv.slug, service: scopeOf(it), delete: [it.key] }), 'Deleted'); reload(); } catch (e) { fail(e); }
    });
  }

  async function historyModal(it) {
    const box = h('div', null, h('p', { class: 'muted' }, 'Loading…'));
    modal('History · ' + it.key, box);
    try {
      const r = await api('GET', `${base}/history?env=${enc(curEnv.slug)}&service=${enc(scopeOf(it))}&key=${enc(it.key)}`);
      box.replaceChildren(h('table', { class: 'list' }, h('tr', null, h('th', null, 'Ver'), h('th', null, 'Change'), h('th', null, 'Value'), h('th')),
        r.versions.map((v) => {
          let shown = false;
          const cell = h('td', { class: 'mono', style: 'word-break:break-all;cursor:pointer' }, v.value == null ? '(deleted)' : '••••••');
          if (v.value != null) cell.onclick = () => { shown = !shown; cell.textContent = shown ? v.value : '••••••'; };
          return h('tr', null, h('td', null, 'v' + v.version),
            h('td', null, v.action, h('div', { class: 'muted small' }, v.by + ' · ' + ago(v.at))), cell,
            h('td', null, canWrite ? h('button', { class: 'sm', onclick: async () => {
              try { saved(await api('POST', `${base}/rollback`, { env: curEnv.slug, service: scopeOf(it), key: it.key, version: v.version }), 'Restored v' + v.version); document.querySelector('.overlay')?.remove(); reload(); } catch (e) { fail(e); }
            } }, 'Restore') : null));
        })));
    } catch (e) { box.replaceChildren(h('p', { class: 'err' }, e.message)); }
  }

  function importModal() {
    const ta = h('textarea', { placeholder: 'DATABASE_URL=postgres://…\nAPI_KEY=…', style: 'min-height:200px', spellcheck: 'false' });
    const ow = h('input', { type: 'checkbox' });
    modal('Paste a .env file', h('div', null, ta, h('label', { class: 'check' }, ow, 'Overwrite existing values')),
      (close) => [h('button', { onclick: close }, 'Cancel'), h('button', { class: 'primary', onclick: async () => {
        try {
          const r = await api('POST', `${base}/import`, { env: curEnv.slug, service: svc, content: ta.value, overwrite: ow.checked });
          close(); saved(r, `${r.created.length} added, ${r.updated.length} updated`); reload();
        } catch (e) { fail(e); }
      } }, 'Import')]);
  }

  const toolbar = h('div', { class: 'row', style: 'margin:.7rem 0' },
    svcSel, h('div', { class: 'grow' }, search),
    h('button', { onclick: async () => { try { await copy(await api('GET', `${base}/export?env=${enc(curEnv.slug)}&service=${enc(svc)}&format=env`), '.env copied'); } catch (e) { fail(e); } }, title: 'Copy as .env' }, '⧉ .env'),
    h('button', { onclick: importModal, disabled: !curEnv.can_write }, '⇪ Paste .env'),
    h('button', { class: 'primary', onclick: () => editModal(null), disabled: !curEnv.can_write }, '＋ Add'));

  mount(layout(org, ...projectHead(org, proj, meta, ''), envTabs, toolbar, list,
    meta.services.length && !svc ? h('p', { class: 'muted small' }, 'Shared variables apply to every service; a service can override any of them.') : null));
  reload();
}

// ---------- project: compare (drift) ----------
async function pageCompare(org, proj, meta, query) {
  const svc = query.get('svc') || '';
  const d = await api('GET', `/orgs/${enc(org)}/projects/${enc(proj)}/secrets/drift?service=${enc(svc)}`);
  const svcSel = meta.services.length ? h('select', { onchange: (e) => go(`/o/${org}/p/${proj}/compare?svc=${enc(e.target.value)}`) },
    h('option', { value: '' }, 'Shared only'), meta.services.map((s) => h('option', { value: s.name, selected: s.name === svc }, s.name))) : null;
  const missing = d.keys.filter((k) => d.envs.some((e) => !k.present[e]));
  const table = d.keys.length ? h('div', { class: 'scroll' }, h('table', { class: 'matrix' },
    h('thead', null, h('tr', null, h('th', null, 'Variable'), d.envs.map((e) => h('th', null, e)))),
    h('tbody', null, d.keys.map((k) => h('tr', null, h('td', null, k.key), d.envs.map((e) => h('td', { class: k.present[e] ? 'yes' : 'no' }, k.present[e] ? '✓' : '✗')))))))
    : h('div', { class: 'card empty' }, 'No variables yet.');
  mount(layout(org, ...projectHead(org, proj, meta, 'compare'),
    h('div', { class: 'row' }, h('p', { class: 'grow muted' }, missing.length ? `${missing.length} variable(s) are missing from at least one environment.` : 'All environments define the same keys. 🎉'), svcSel),
    table));
}

// ---------- project: settings ----------
async function pageSettings(org, proj, meta) {
  const base = `/orgs/${enc(org)}/projects/${enc(proj)}`;
  const isAdmin = rank(meta.role) >= rank('admin');
  const refresh = () => pageProject(org, proj, 'settings', new URLSearchParams());

  const repo = h('input', { value: meta.project.repo_url, placeholder: 'https://github.com/acme/shop' });
  const general = h('div', { class: 'card stack' }, h('h2', null, 'General'),
    h('div', null, h('label', null, 'Repository URL (informational — envx never accesses your code)'), repo),
    h('button', { disabled: !isAdmin, onclick: async () => { try { await api('PATCH', base, { repo_url: repo.value }); toast('Saved'); } catch (e) { fail(e); } } }, 'Save'));

  // services
  const sn = h('input', { placeholder: 'api' }), sp = h('input', { placeholder: 'apps/api (path from repo root)' });
  const services = h('div', { class: 'card stack' }, h('h2', null, 'Services'),
    h('p', { class: 'muted small' }, 'For monorepos: one service per deployable folder. The CLI picks the right one from your current directory.'),
    meta.services.length ? h('table', { class: 'list' }, meta.services.map((s) => h('tr', null, h('td', { class: 'mono' }, s.name), h('td', { class: 'muted mono' }, s.path || '—'),
      h('td', { style: 'text-align:right' }, isAdmin ? h('button', { class: 'sm danger', onclick: () => confirmBox('Delete service ' + s.name + '?', 'All of its variables in every environment are deleted.', 'Delete', async () => {
        try { await api('DELETE', `${base}/services/${enc(s.name)}`); refresh(); } catch (e) { fail(e); } }) }, 'Delete') : null)))) : h('p', { class: 'muted' }, 'No services — this project uses shared variables only.'),
    rank(meta.role) >= rank('member') ? h('div', { class: 'row' }, h('div', { class: 'grow' }, sn), h('div', { class: 'grow' }, sp), h('button', { onclick: async () => {
      try { await api('POST', `${base}/services`, { name: sn.value, path: sp.value }); refresh(); } catch (e) { fail(e); } } }, 'Add')) : null);

  // environments
  const en = h('input', { placeholder: 'qa' });
  const roleSel = (cur, onch) => h('select', { class: 'sm', disabled: !isAdmin, onchange: onch }, rolesList.slice(0, 3).map((r) => h('option', { value: r, selected: r === cur }, r)));
  const envs = h('div', { class: 'card stack' }, h('h2', null, 'Environments & access'),
    h('p', { class: 'muted small' }, 'Minimum role required to read and to write each environment. Keep production to admins.'),
    h('div', { class: 'scroll' }, h('table', { class: 'list' }, h('tr', null, h('th', null, 'Environment'), h('th', null, 'Read'), h('th', null, 'Write'), h('th', { title: 'A second person must approve every change' }, 'Approval'), h('th')),
      meta.envs.map((e) => h('tr', null, h('td', null, e.name), h('td', null, roleSel(e.read_role, async (ev) => { try { await api('PATCH', `${base}/envs/${e.slug}`, { read_role: ev.target.value }); toast('Updated'); } catch (x) { fail(x); } })),
        h('td', null, roleSel(e.write_role, async (ev) => { try { await api('PATCH', `${base}/envs/${e.slug}`, { write_role: ev.target.value }); toast('Updated'); } catch (x) { fail(x); } })),
        h('td', null, h('input', { type: 'checkbox', 'aria-label': 'Require approval in ' + e.name, checked: e.approval, disabled: !isAdmin, onchange: async (ev) => { try { await api('PATCH', `${base}/envs/${e.slug}`, { approval: ev.target.checked }); toast('Updated'); } catch (x) { fail(x); } } })),
        h('td', { style: 'text-align:right' }, isAdmin ? h('button', { class: 'sm danger', onclick: () => confirmBox('Delete ' + e.name + '?', 'All variables in this environment are deleted permanently.', 'Delete', async () => {
          try { await api('DELETE', `${base}/envs/${e.slug}`); refresh(); } catch (x) { fail(x); } }) }, 'Delete') : null))))),
    isAdmin ? h('div', { class: 'row' }, h('div', { class: 'grow' }, en), h('button', { onclick: async () => { try { await api('POST', `${base}/envs`, { name: en.value }); refresh(); } catch (e) { fail(e); } } }, 'Add environment')) : null);

  // tokens
  const tokens = h('div', { class: 'card stack' }, h('h2', null, 'Access tokens (CI & servers)'), h('p', { class: 'muted small' }, 'Read-only. Scope a token to one environment and/or one service.'));
  if (isAdmin) {
    const tl = h('div');
    const tn = h('input', { placeholder: 'github-actions' });
    const te = h('select', null, h('option', { value: '' }, 'Any environment'), meta.envs.map((e) => h('option', { value: e.slug }, e.name)));
    const ts = h('select', null, h('option', { value: '' }, 'Any service'), meta.services.map((s) => h('option', { value: s.name }, s.name)));
    const loadTokens = async () => {
      const r = await api('GET', `${base}/tokens`);
      tl.replaceChildren(r.tokens.length ? h('table', { class: 'list' }, r.tokens.map((t) => h('tr', null,
        h('td', null, t.name, h('div', { class: 'muted small' }, `${t.env || 'any env'} · ${t.service || 'any service'} · used ${ago(t.last_used)}`)),
        h('td', { style: 'text-align:right' }, h('button', { class: 'sm danger', onclick: async () => { await api('DELETE', `${base}/tokens/${t.id}`); loadTokens(); } }, 'Revoke'))))) : h('p', { class: 'muted' }, 'No tokens.'));
    };
    tokens.append(tl, h('div', { class: 'row' }, h('div', { class: 'grow' }, tn), te, ts, h('button', { onclick: async () => {
      try {
        const r = await api('POST', `${base}/tokens`, { name: tn.value, env: te.value, service: ts.value });
        modal('Token created', h('div', null, h('p', { class: 'muted' }, 'Copy it now — it won\'t be shown again.'), h('pre', { class: 'mono', style: 'word-break:break-all;white-space:pre-wrap' }, r.token),
          h('p', { class: 'small muted' }, 'In CI: set ENVX_SERVER and ENVX_TOKEN, then run '), h('pre', null, 'envx run -e production -- npm run deploy')),
          (close) => [h('button', { class: 'primary', onclick: () => copy(r.token, 'Token copied') }, 'Copy'), h('button', { onclick: close }, 'Done')]);
        loadTokens();
      } catch (e) { fail(e); }
    } }, 'Create token')));
    loadTokens();
  } else tokens.append(h('p', { class: 'muted' }, 'Only admins can manage tokens.'));

  // setup snippet
  const pfJson = JSON.stringify({ server: location.origin, org, project: proj, services: Object.fromEntries(meta.services.filter((s) => s.path).map((s) => [s.name, s.path])) }, null, 2);
  const setup = h('div', { class: 'card stack' }, h('h2', null, 'Use it in your repo'),
    h('pre', null, `envx login\ncd your-repo\nenvx init --org ${org} --project ${proj}\nenvx run -- npm run dev`),
    h('p', { class: 'muted small' }, 'This file is committed to git — it contains no secrets:'), h('pre', null, '.envx.json\n' + pfJson),
    h('button', { class: 'sm', onclick: () => copy(pfJson, '.envx.json copied') }, 'Copy .envx.json'));

  const danger = isAdmin ? h('div', { class: 'card' }, h('h2', null, 'Danger zone'), h('button', { class: 'danger', onclick: () => confirmBox('Delete ' + meta.project.name + '?', 'All services, environments and variables are permanently deleted.', 'Delete project', async () => {
    try { await api('DELETE', base); go('/o/' + org); } catch (e) { fail(e); } }) }, 'Delete this project')) : null;

  mount(layout(org, ...projectHead(org, proj, meta, 'settings'), h('div', { class: 'stack' }, setup, services, envs, githubCard(base, meta, isAdmin), webhooksCard(base, isAdmin), tokens, general, danger)));
}

// ---------- change requests ----------
async function pageChanges(org, proj, meta) {
  const base = `/orgs/${enc(org)}/projects/${enc(proj)}/changes`;
  const { changes } = await api('GET', base);
  const act = async (c, verb) => { try { await api('POST', `${base}/${c.id}/${verb}`); toast(verb === 'approve' ? 'Approved and applied' : 'Rejected'); } catch (e) { fail(e); } pageChanges(org, proj, meta); };
  const review = async (c) => {
    try {
      const d = await api('GET', `${base}/${c.id}`);
      modal('Change by ' + c.created_by, h('div', null, h('p', { class: 'muted small' }, c.env + ' · ' + (c.service || 'shared')),
        h('table', { class: 'list' }, Object.entries(d.set || {}).map(([k, v]) => h('tr', null, h('td', { class: 'mono' }, k), h('td', { class: 'mono', style: 'word-break:break-all' }, v))),
          (d.delete || []).map((k) => h('tr', null, h('td', { class: 'mono' }, k), h('td', { class: 'err' }, 'delete')))),
        d.replace ? h('p', { class: 'err' }, 'Everything else in this scope will be deleted.') : null),
      (close) => [c.can_review || c.mine ? h('button', { class: 'danger', onclick: () => { close(); act(c, 'reject'); } }, c.mine ? 'Withdraw' : 'Reject') : null,
        c.can_review ? h('button', { class: 'primary', onclick: () => { close(); act(c, 'approve'); } }, 'Approve') : h('button', { onclick: close }, 'Close')]);
    } catch (e) { fail(e); }
  };
  mount(layout(org, ...projectHead(org, proj, meta, 'changes'),
    h('p', { class: 'muted' }, 'Environments with approval turned on (Settings) collect changes here until a second person approves them.'),
    changes.length ? h('div', { class: 'card scroll' }, h('table', { class: 'list' }, changes.map((c) => h('tr', null,
      h('td', null, h('b', null, c.env), ' · ', c.service || 'shared', h('div', { class: 'small mono', style: 'word-break:break-word' }, c.summary), h('div', { class: 'muted small' }, c.created_by + ' · ' + ago(c.created_at))),
      h('td', { style: 'text-align:right' }, c.status === 'pending' ? h('button', { class: 'sm primary', onclick: () => review(c) }, c.can_review ? 'Review' : 'View')
        : h('span', { class: 'pill gray' }, c.status, h('span', { class: 'small' }, c.reviewed_by ? ' by ' + c.reviewed_by : ''))))))) : h('div', { class: 'card empty' }, 'No change requests.')));
}

// ---------- webhooks ----------
function webhooksCard(base, isAdmin) {
  const box = h('div', { class: 'card stack' }, h('h2', null, 'Notifications'),
    h('p', { class: 'muted small' }, 'Post to Slack, Discord or any HTTPS webhook when variables change. Names only, never values.'));
  if (!isAdmin) return null;
  const list = h('div'), url = h('input', { type: 'password', autocomplete: 'off', placeholder: 'https://hooks.slack.com/services/…' });
  const draw = async () => {
    try {
      const { webhooks } = await api('GET', base + '/webhooks');
      list.replaceChildren(webhooks.length ? h('table', { class: 'list' }, webhooks.map((w) => h('tr', null,
        h('td', null, w.host, h('div', { class: 'muted small' }, w.last_status ? w.last_status + ' · ' + ago(w.last_at) : 'not used yet')),
        h('td', { style: 'text-align:right;white-space:nowrap' }, h('button', { class: 'sm', onclick: async () => { try { const r = await api('POST', `${base}/webhooks/${w.id}/test`); toast(r.status === 'ok' ? 'Delivered' : r.status, r.status !== 'ok'); } catch (e) { fail(e); } draw(); } }, 'Test'), ' ',
          h('button', { class: 'sm danger', onclick: async () => { try { await api('DELETE', `${base}/webhooks/${w.id}`); } catch (e) { fail(e); } draw(); } }, 'Remove'))))) : h('p', { class: 'muted' }, 'No webhooks.'));
    } catch (e) { list.replaceChildren(h('p', { class: 'err' }, e.message)); }
  };
  box.append(list, h('div', { class: 'row' }, h('div', { class: 'grow' }, url), h('button', { onclick: async () => {
    try {
      const r = await api('POST', base + '/webhooks', { url: url.value }); url.value = ''; draw();
      modal('Webhook added', h('div', null, h('p', null, 'For your own endpoint, check the X-Envx-Signature header (HMAC-SHA256 of the body) with this secret. Slack and Discord don\'t need it.'), h('pre', { class: 'mono', style: 'word-break:break-all;white-space:pre-wrap' }, r.secret)),
        (close) => [h('button', { onclick: () => copy(r.secret, 'Copied') }, 'Copy'), h('button', { class: 'primary', onclick: close }, 'Done')]);
    } catch (e) { fail(e); }
  } }, 'Add webhook')));
  draw();
  return box;
}

// ---------- GitHub Actions sync card ----------
function githubCard(base, meta, isAdmin) {
  const box = h('div', { class: 'card stack' }, h('h2', null, 'GitHub Actions secrets'),
    h('p', { class: 'muted small' }, 'Keep a repository\'s Actions secrets in sync with envx — private repos included. Only secrets envx created are ever updated or removed.'));
  if (!isAdmin) { box.append(h('p', { class: 'muted' }, 'Only admins can configure this.')); return box; }
  const body = h('div', { class: 'stack' });
  box.append(body);

  async function draw() {
    let st;
    try { st = await api('GET', base + '/github'); } catch (e) { body.replaceChildren(h('p', { class: 'err' }, e.message)); return; }

    const repo = h('input', { placeholder: 'owner/name', value: st.repo || '' });
    const token = h('input', { type: 'password', autocomplete: 'off', placeholder: st.connected ? 'leave empty to keep the current token' : 'github_pat_…' });
    const connect = h('div', null,
      h('label', null, 'Repository'), repo,
      h('label', null, 'GitHub token'), token,
      h('p', { class: 'muted small' }, 'Use a fine-grained token limited to this one repository with “Secrets: Read and write” (add “Administration: Read and write” only if you sync to GitHub environments). It is stored encrypted and never shown again.'),
      h('button', { class: 'primary', onclick: async () => {
        try { const r = await api('PUT', base + '/github', { repo: repo.value, token: token.value }); toast('Connected to ' + r.repo); draw(); } catch (e) { fail(e); }
      } }, st.connected ? 'Update connection' : 'Connect repository'));
    if (!st.connected) { body.replaceChildren(connect); return; }

    const rows = st.targets.length ? h('div', { class: 'scroll' }, h('table', { class: 'list' }, st.targets.map((t) => h('tr', null,
      h('td', null, h('b', null, t.env), ' · ', t.service || 'shared', ' → ', t.github_environment ? 'environment ' + t.github_environment : 'repo secrets', t.prefix ? ' (prefix ' + t.prefix + ')' : '',
        h('div', { class: 'muted small' }, (t.auto ? 'auto-sync · ' : 'manual · ') + t.synced + ' synced · ' + (t.last_status || 'not synced yet') + (t.last_sync_at ? ' · ' + ago(t.last_sync_at) : ''))),
      h('td', { style: 'text-align:right;white-space:nowrap' },
        h('button', { class: 'sm', onclick: async (e) => { e.target.disabled = true; try { const r = await api('POST', base + '/github/sync', { target: t.id }); const x = r.results[0]; x.error ? toast(x.error, true) : toast(`Synced ${x.set} secrets`); } catch (x) { fail(x); } draw(); } }, 'Sync now'), ' ',
        h('button', { class: 'sm danger', onclick: () => removeTarget(t) }, 'Remove')))))) : h('p', { class: 'muted' }, 'No sync targets yet — add one below.');

    const env = h('select', null, meta.envs.map((e) => h('option', { value: e.slug }, e.name)));
    const svc = h('select', null, h('option', { value: '' }, 'Shared'), meta.services.map((s) => h('option', { value: s.name }, s.name)));
    const ghEnv = h('input', { placeholder: 'GitHub environment (optional)' });
    const prefix = h('input', { placeholder: 'Name prefix (optional)', class: 'mono' });
    const auto = h('input', { type: 'checkbox', checked: true });
    const add = h('div', { class: 'stack' }, h('h3', null, 'Add a sync target'),
      h('div', { class: 'row' }, env, svc), h('div', { class: 'row' }, h('div', { class: 'grow' }, ghEnv), h('div', { class: 'grow' }, prefix)),
      h('label', { class: 'check' }, auto, 'Sync automatically whenever variables change'),
      h('div', { class: 'row' }, h('button', { onclick: async () => {
        try { await api('POST', base + '/github/targets', { env: env.value, service: svc.value, github_environment: ghEnv.value, prefix: prefix.value, auto: auto.checked }); draw(); } catch (e) { fail(e); }
      } }, 'Add target'),
      h('button', { class: 'primary', disabled: !st.targets.length, onclick: async (e) => {
        e.target.disabled = true;
        try { const r = await api('POST', base + '/github/sync', {}); const bad = r.results.filter((x) => x.error); bad.length ? toast(bad[0].error, true) : toast('All targets synced'); } catch (x) { fail(x); }
        draw();
      } }, 'Sync all now')));

    body.replaceChildren(
      h('div', { class: 'row' }, h('span', { class: 'pill' }, 'Connected'), h('b', { class: 'mono' }, st.repo), h('span', { class: 'spacer' }),
        h('button', { class: 'sm danger', onclick: () => confirmBox('Disconnect GitHub?', 'Sync stops. Secrets already created in GitHub are left in place.', 'Disconnect', async () => {
          try { await api('DELETE', base + '/github'); draw(); } catch (e) { fail(e); } }) }, 'Disconnect')),
      rows, add, h('details', null, h('summary', { class: 'muted small' }, 'Change repository or token'), connect));
  }

  function removeTarget(t) {
    modal('Remove sync target?', h('p', { class: 'muted' }, 'You can also delete the ' + t.synced + ' secrets envx created in GitHub for this target.'), (close) => [
      h('button', { onclick: close }, 'Cancel'),
      h('button', { onclick: async () => { close(); try { await api('DELETE', `${base}/github/targets/${t.id}`); draw(); } catch (e) { fail(e); } } }, 'Remove target only'),
      h('button', { class: 'primary danger-solid', onclick: async () => { close(); try { await api('DELETE', `${base}/github/targets/${t.id}?purge=1`); toast('Removed and purged from GitHub'); draw(); } catch (e) { fail(e); } } }, 'Remove + delete from GitHub')]);
  }
  draw();
  return box;
}

// ---------- members & audit ----------
async function pageMembers(org) {
  const d = await api('GET', `/orgs/${enc(org)}`);
  const isAdmin = rank(d.role) >= rank('admin');
  const email = h('input', { type: 'email', placeholder: 'teammate@company.com' });
  const role = h('select', null, ['member', 'viewer', 'admin'].map((r) => h('option', { value: r }, r)));
  const linkBox = h('div');
  const invite = isAdmin && !d.org.personal ? h('div', { class: 'card stack' }, h('h2', null, 'Invite a teammate'),
    h('div', { class: 'row' }, h('div', { class: 'grow' }, email), role, h('button', { class: 'primary', onclick: async () => {
      try {
        const r = await api('POST', `/orgs/${enc(org)}/invites`, { email: email.value, role: role.value });
        linkBox.replaceChildren(h('p', { class: 'muted small' }, (r.emailed ? 'Invitation e-mailed to ' : 'Send this link to ') + r.email + ' (valid 7 days):'), h('pre', { style: 'word-break:break-all;white-space:pre-wrap' }, r.link), h('button', { class: 'sm', onclick: () => copy(r.link, 'Invite link copied') }, 'Copy link'));
      } catch (e) { fail(e); }
    } }, 'Create invite link')), linkBox) : null;
  const members = h('div', { class: 'card' }, h('h2', null, 'Members'), h('table', { class: 'list' }, d.members.map((m) => h('tr', null,
    h('td', null, m.name, h('div', { class: 'muted small' }, m.email)),
    h('td', null, isAdmin ? h('select', { onchange: async (e) => { try { await api('PATCH', `/orgs/${enc(org)}/members/${m.id}`, { role: e.target.value }); toast('Role updated'); } catch (x) { fail(x); pageMembers(org); } } },
      rolesList.map((r) => h('option', { value: r, selected: r === m.role }, r))) : h('span', { class: 'pill' }, m.role)),
    h('td', { style: 'text-align:right' }, (isAdmin || m.id === S.me.user.id) ? h('button', { class: 'sm danger', onclick: () => confirmBox(m.id === S.me.user.id ? 'Leave organization?' : 'Remove ' + m.email + '?', 'They lose access immediately.', 'Confirm', async () => {
      try { await api('DELETE', `/orgs/${enc(org)}/members/${m.id}`); if (m.id === S.me.user.id) { await loadMe(); go('/'); } else pageMembers(org); } catch (x) { fail(x); } }) }, m.id === S.me.user.id ? 'Leave' : 'Remove') : null)))));
  const pending = d.invites.length ? h('div', { class: 'card' }, h('h2', null, 'Pending invites'), h('table', { class: 'list' }, d.invites.map((i) => h('tr', null,
    h('td', null, i.email, h('div', { class: 'muted small' }, i.role + ' · expires ' + new Date(i.expires_at * 1000).toLocaleDateString())),
    h('td', { style: 'text-align:right' }, h('button', { class: 'sm', onclick: async () => { await api('DELETE', `/orgs/${enc(org)}/invites/${i.id}`); pageMembers(org); } }, 'Cancel'))))) ) : null;
  mount(layout(org, h('div', { class: 'small muted' }, h('a', { href: '#/o/' + org }, d.org.name), ' / '), h('h1', null, 'Members'), h('div', { class: 'stack', style: 'margin-top:.8rem' }, invite, members, pending)));
}

async function pageAudit(org) {
  const d = await api('GET', `/orgs/${enc(org)}/audit?limit=200`);
  mount(layout(org, h('div', { class: 'small muted' }, h('a', { href: '#/o/' + org }, 'Back'), ' / '), h('h1', null, 'Audit log'),
    h('p', { class: 'muted small' }, 'Who did what, and when. Secret values are never recorded.'),
    h('div', { class: 'card scroll' }, d.events.length ? h('table', { class: 'list' }, h('tr', null, h('th', null, 'When'), h('th', null, 'Who'), h('th', null, 'Action'), h('th', null, 'Detail')),
      d.events.map((e) => h('tr', null, h('td', { class: 'muted small', title: new Date(e.at * 1000).toLocaleString() }, ago(e.at)), h('td', { class: 'small' }, e.actor),
        h('td', null, h('span', { class: 'pill' }, e.action)), h('td', { class: 'small mono', style: 'word-break:break-all' }, [e.project ? e.project + ' · ' : '', e.target, e.detail ? ' — ' + e.detail : ''].join(''))))) : h('p', { class: 'muted' }, 'Nothing yet.'))));
}

// ---------- approve a terminal login (envx login --web) ----------
async function pageCliApprove(query) {
  const code = (query.get('code') || '').toUpperCase();
  const done = h('div');
  mount(layout(null, h('div', { class: 'narrow card stack' },
    h('h1', null, 'Sign in the envx CLI'),
    h('p', null, 'A terminal is asking to sign in as ', h('b', null, S.me.user.email), '.'),
    h('p', { class: 'muted small' }, 'Approve only if your terminal shows exactly this code:'),
    h('pre', { class: 'mono', style: 'font-size:1.6rem;text-align:center;letter-spacing:.15em' }, code || '—'),
    done,
    h('div', { class: 'row' },
      h('button', { class: 'primary', disabled: !code, onclick: async (e) => {
        e.target.disabled = true;
        try { await api('POST', '/auth/cli/approve', { user_code: code }); done.replaceChildren(h('p', { class: 'yes' }, '✓ Approved — you can return to your terminal.')); }
        catch (x) { e.target.disabled = false; done.replaceChildren(h('p', { class: 'err' }, x.message)); }
      } }, 'Approve'),
      h('a', { class: 'btn', href: '#/' }, 'Cancel')))));
}

// ---------- account ----------
function twoFactorCard() {
  const box = h('div', { class: 'card stack' });
  const code = () => h('input', { class: 'mono', autocomplete: 'one-time-code', placeholder: '123456' });
  const draw = () => {
    if (S.me.two_factor) {
      const c = code();
      box.replaceChildren(h('h2', null, 'Two-factor authentication ', h('span', { class: 'pill' }, 'on')), h('p', { class: 'muted small' }, 'Enter a current code or a recovery code to turn it off.'), c,
        h('button', { class: 'danger', onclick: async () => { try { await api('POST', '/me/2fa/disable', { code: c.value }); S.me.two_factor = false; toast('Two-factor is off'); draw(); } catch (e) { fail(e); } } }, 'Turn off'));
      return;
    }
    box.replaceChildren(h('h2', null, 'Two-factor authentication'), h('p', { class: 'muted small' }, 'Ask for a code from an authenticator app when signing in with your password.'),
      h('button', { onclick: async () => {
        try {
          const r = await api('POST', '/me/2fa/setup'); const c = code();
          box.replaceChildren(h('h2', null, 'Set up two-factor'), h('p', null, '1. Add this key to your authenticator app (time-based), or on a phone ', h('a', { href: r.uri }, 'open it in the app'), '.'),
            h('pre', { class: 'mono', style: 'word-break:break-all;white-space:pre-wrap' }, r.secret.match(/.{1,4}/g).join(' ')), h('button', { class: 'sm', onclick: () => copy(r.secret, 'Key copied') }, 'Copy key'),
            h('label', null, '2. Enter the code it shows'), c,
            h('button', { class: 'primary', onclick: async () => {
              try {
                const x = await api('POST', '/me/2fa/enable', { code: c.value }); S.me.two_factor = true; draw();
                modal('Save your recovery codes', h('div', null, h('p', null, 'Each works once if you lose your phone. They are not shown again.'), h('pre', { class: 'mono' }, x.recovery_codes.join('\n'))),
                  (close) => [h('button', { onclick: () => copy(x.recovery_codes.join('\n'), 'Copied') }, 'Copy'), h('button', { class: 'primary', onclick: close }, 'I saved them')]);
              } catch (e) { fail(e); }
            } }, 'Turn on'));
        } catch (e) { fail(e); }
      } }, 'Set up'));
  };
  draw();
  return box;
}

function sessionsCard() {
  const list = h('div');
  const draw = async () => {
    try {
      const { sessions } = await api('GET', '/me/sessions');
      list.replaceChildren(h('table', { class: 'list' }, sessions.map((s) => h('tr', null,
        h('td', null, s.name || s.kind, s.current ? h('span', { class: 'pill' }, 'this one') : null, h('div', { class: 'muted small' }, 'used ' + ago(s.last_used || s.created_at))),
        h('td', { style: 'text-align:right' }, s.current ? null : h('button', { class: 'sm danger', onclick: async () => { try { await api('DELETE', '/me/sessions/' + s.id); } catch (e) { fail(e); } draw(); } }, 'Sign out'))))));
    } catch (e) { list.replaceChildren(h('p', { class: 'err' }, e.message)); }
  };
  draw();
  return h('div', { class: 'card stack' }, h('h2', null, 'Signed-in devices'), list);
}

async function pageAccount() {
  const cur = h('input', { type: 'password', autocomplete: 'current-password' }), nw = h('input', { type: 'password', autocomplete: 'new-password', placeholder: 'At least 10 characters' });
  mount(layout(null, h('h1', null, 'Account'), h('div', { class: 'stack', style: 'margin-top:.8rem' },
    h('div', { class: 'card' }, h('b', null, S.me.user.name), h('div', { class: 'muted' }, S.me.user.email)),
    h('div', { class: 'card stack' }, h('h2', null, 'Change password'), h('label', null, 'Current password (leave empty if you signed in with GitHub)'), cur, h('label', null, 'New password'), nw,
      h('button', { onclick: async () => { try { await api('POST', '/me/password', { current: cur.value, new: nw.value }); toast('Password changed — other sessions signed out'); cur.value = nw.value = ''; } catch (e) { fail(e); } } }, 'Update password')),
    twoFactorCard(), sessionsCard(),
    h('div', { class: 'card stack' }, h('h2', null, 'CLI'), h('pre', null, `envx login --web --server ${location.origin}`), h('p', { class: 'muted small' }, 'Install the envx binary, run this, and approve in your browser.')),
    h('button', { class: 'danger', onclick: async () => { await api('POST', '/auth/logout'); S.me = null; go('/login'); } }, 'Sign out'))));
}

// ---------- router ----------
async function route() {
  document.querySelectorAll('.overlay').forEach((o) => o.remove()); // a dialog belongs to the page it was opened on
  try {
    if (!S.cfg) S.cfg = await api('GET', '/config');
    const raw = location.hash.replace(/^#/, '') || '/';
    const [path, qs] = raw.split('?');
    const query = new URLSearchParams(qs || '');
    const seg = path.split('/').filter(Boolean).map(decodeURIComponent);

    if (seg[0] === 'login') { if (S.cfg.first_run) return go('/signup'); return pageLogin(query); }
    if (seg[0] === 'signup') { if (!S.me) await loadMe().catch(() => {}); return pageSignup(null, query); }
    if (seg[0] === 'forgot') return pageForgot();
    if (seg[0] === 'reset') return pageReset(seg[1] || '');
    if (seg[0] === 'join') { if (!S.me) await loadMe().catch(() => {}); return pageSignup(seg[1]); }

    if (!S.me) { try { await loadMe(); } catch {
      if (S.cfg.first_run) return go('/signup');
      if (seg.length) sessionStorage.setItem('envx.next', raw); // come back here after signing in
      return go('/login');
    } }
    if (!seg.length) {
      const next = sessionStorage.getItem('envx.next');
      if (next) { sessionStorage.removeItem('envx.next'); return go(next); }
      const last = localStorage.getItem('envx.org');
      const o = S.me.orgs.find((x) => x.slug === last) || S.me.orgs[0];
      return go('/o/' + o.slug);
    }
    if (seg[0] === 'account') return pageAccount();
    if (seg[0] === 'cli') return pageCliApprove(query);
    if (seg[0] === 'o' && seg[1]) {
      localStorage.setItem('envx.org', seg[1]);
      if (seg[2] === 'members') return pageMembers(seg[1]);
      if (seg[2] === 'audit') return pageAudit(seg[1]);
      if (seg[2] === 'p' && seg[3]) return pageProject(seg[1], seg[3], seg[4] || '', query);
      return pageOrg(seg[1]);
    }
    mount(layout(null, h('div', { class: 'empty' }, 'Page not found.')));
  } catch (e) {
    if (e.message !== 'Please sign in') mount(S.me ? layout(null, h('div', { class: 'card empty err' }, e.message)) : h('div', { class: 'narrow card err' }, e.message));
  }
}

window.addEventListener('hashchange', route);
route();
if ('serviceWorker' in navigator && location.protocol.startsWith('http')) navigator.serviceWorker.register('sw.js').catch(() => {});
