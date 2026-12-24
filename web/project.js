'use strict';
/* One project: variables, compare, changes and history. Its settings are in settings.js. */

const isLive = (e) => ['main', 'production'].includes(e.slug);
const canSend = (e) => (e.can_read && e.can_write) || e.can_propose;
const saved = (r, msg) => toast(r && r.pending ? 'Sent for approval. A teammate has to approve it.' : msg);

const repoLine = (u) => (u ? h('p', { class: 'muted' }, /^https?:\/\//.test(u) ? h('a', { href: u, target: '_blank', rel: 'noopener noreferrer', class: 'muted' }, u.replace(/^https?:\/\//, '')) : u) : null);
function projectHead(org, proj, meta, active) {
  requestAnimationFrame(() => { const nav = document.querySelector('.subnav'), on = nav?.querySelector('.on'); if (on) nav.scrollLeft = on.offsetLeft - 60; }); // on a phone the row is longer than the screen
  const tabs = [['', 'Variables'], ['compare', 'Compare'], ['changes', 'Changes'], ['history', 'History'], ['settings', 'Settings']];
  return [
    h('div', { class: 'small muted crumbs' }, linkTo('/o/' + org, meta.org.name), ' / '),
    h('div', { class: 'head', style: 'margin-bottom:0' }, avatar(meta.project.name, 'badge'), h('div', { class: 'grow' }, h('h1', null, meta.project.name, meta.project.restricted ? [' ', h('span', { title: 'Only people who were added can open it' }, icon('lock'))] : null), repoLine(meta.project.repo_url))),
    h('nav', { class: 'subnav', 'aria-label': meta.project.name }, tabs.map(([k, label]) =>
      h('a', { href: `#/o/${org}/p/${proj}` + (k ? '/' + k : ''), class: active === k ? 'on' : '', 'aria-current': active === k ? 'page' : null }, label))),
  ];
}
// The dev -> stage -> main steps. They look and work the same on every page.
const envSteps = (envs, cur, onpick) => h('div', { class: 'tabs' }, envs.map((e, i) => [i ? h('i', { 'aria-hidden': 'true' }) : null, h('button', {
  type: 'button', 'aria-pressed': String(e.slug === cur.slug), class: 'tab' + (e.slug === cur.slug ? ' on' : '') + (isLive(e) ? ' live' : '') + (e.can_read ? '' : ' lock'), onclick: () => onpick(e.slug),
}, h('img', { src: picture(e.slug, i), alt: '' }), e.can_read ? null : icon('lock'), h('span', null, h('b', null, e.name), h('small', null, !e.can_read ? 'Locked' : e.approval ? 'Needs approval' : isLive(e) ? 'Live app' : i ? 'Testing' : 'Development')))]));
const serviceSelect = (meta, svc, onpick, first) => (meta.services.length ? h('select', { 'aria-label': 'Service', onchange: (e) => onpick(e.target.value) },
  h('option', { value: '' }, first || 'Shared (all services)'), meta.services.map((s) => h('option', { value: s.name, selected: s.name === svc }, s.name + (s.path ? '  ·  ' + s.path : '')))) : null);

async function pageProject(org, proj, tab, query) {
  const meta = await api('GET', `/orgs/${enc(org)}/projects/${enc(proj)}`);
  if (tab === 'settings') return pageSettings(org, proj, meta);
  if (tab === 'changes') return pageChanges(org, proj, meta);
  if (tab === 'compare') return pageCompare(org, proj, meta, query);
  if (tab === 'history') return pageHistory(org, proj, meta, query);
  const envs = meta.envs;
  if (!envs.length) return mount(layout(org, ...projectHead(org, proj, meta, ''), scene('easel', 'No environments', 'Dev, stage and main are a good start. Add them in the settings.', rank(meta.role) >= rank('admin') ? linkBtn(`/o/${org}/p/${proj}/settings`, 'Open settings', 'gear', 'primary') : null)));
  const svc = query.get('svc') || '';
  const curEnv = envs.find((e) => e.slug === query.get('env')) || envs.find((e) => e.can_read) || envs[0];
  const at = (e, s, more) => `/o/${org}/p/${proj}?env=${enc(e)}&svc=${enc(s)}` + (more || '');
  const nav = (e, s) => go(at(e, s));
  const next = envs[envs.indexOf(curEnv) + 1];
  const steps = h('div', { class: 'flow' }, envSteps(envs, curEnv, (e) => nav(e, svc)), h('span', { class: 'spacer' }),
    next && curEnv.can_read ? h('button', { type: 'button', id: 'promote', onclick: () => promoteModal(next), disabled: !canSend(next), title: canSend(next) ? '' : `Only ${next.write_role}s can change ${next.name}. Turn on approval in Settings and members can propose changes.` }, 'Promote to ' + next.name, icon('arrow')) : null);

  const list = h('div');
  const search = h('input', { type: 'search', placeholder: 'Find a variable', 'aria-label': 'Find a variable', id: 'find', oninput: () => draw() });
  let items = [], canWrite = false, own = { allowed: false, values: [] };

  const base = `/orgs/${enc(org)}/projects/${enc(proj)}/secrets`;
  const scopeOf = (it) => (it.scope === 'shared' ? '' : it.scope);
  const after = () => reload().then(() => { pending(); gaps(); });

  async function reload() {
    if (!curEnv.can_read) return void list.replaceChildren(locked());
    try {
      const [r, mine] = await Promise.all([api('GET', `${base}?env=${enc(curEnv.slug)}&service=${enc(svc)}&resolved=1`),
        api('GET', `${base}/personal?env=${enc(curEnv.slug)}&service=${enc(svc)}`).catch(() => own)]);
      items = r.secrets; canWrite = r.can_write; own = mine; draw();
    } catch (e) { if (e.message !== 'Please sign in') list.replaceChildren(problem(e, org)); }
  }

  function locked() {
    const ask = S.me && !meta.org.personal;
    return scene('locked', curEnv.name + ' is locked', h('p', null, `Only ${curEnv.read_role}s can see these values.`, curEnv.can_propose ? ' You can still propose a change. An admin sees it and decides.' : ask ? ' If you need them for a while, ask.' : ''),
      [curEnv.can_propose ? h('button', { type: 'button', class: 'primary', onclick: () => editModal(null) }, 'Propose a change') : null,
        ask ? h('button', { type: 'button', onclick: () => askModal(org, proj, meta, curEnv) }, icon('key'), 'Ask for access') : null], { photo: photoOf(curEnv) });
  }
  const photoOf = (e) => picture(e.slug, envs.indexOf(e)).slice(0, -5);

  function draw() {
    const f = search.value.trim().toLowerCase();
    const shown = items.filter((i) => !f || i.key.toLowerCase().includes(f) || (i.note || '').toLowerCase().includes(f));
    if (!items.length) return list.replaceChildren(blank());
    list.replaceChildren(shown.length ? h('div', { class: 'vars' }, shown.map(row)) : scene('lens', `Nothing matches “${search.value.trim()}”`, 'The search looks at names and notes, in this environment only.', btn('Show all', () => { search.value = ''; draw(); })));
  }

  // An empty environment explains the next step instead of just being empty.
  function blank() {
    const before = envs[envs.indexOf(curEnv) - 1];
    if (before) return scene(null, curEnv.name + ' is empty',
      before.can_read && canSend(curEnv) ? `Bring the variables over from ${before.name}, and give the ones that differ their own value.` : 'Nothing here yet.',
      before.can_read && canSend(curEnv) ? h('button', { type: 'button', class: 'primary', onclick: () => nav(before.slug, svc) }, 'Start from ' + before.name) : null, { photo: photoOf(curEnv) });
    const step = (n, t, ...x) => h('li', null, h('span', { class: 'n' }, n), h('div', null, h('h3', null, t), ...x));
    return h('ol', { class: 'steps' },
      step('1', 'Bring your .env', h('p', { class: 'muted' }, canWrite ? 'Drop the file here, or paste it. Nothing is stored in git.' : 'A teammate with write access adds the first variables.'),
        canWrite ? h('div', { class: 'row' }, h('button', { type: 'button', class: 'primary', onclick: () => importModal() }, icon('paste'), 'Add a .env file'), h('button', { type: 'button', onclick: () => editModal(null) }, 'Type one in')) : null),
      step('2', 'Connect your repo', h('p', { class: 'muted' }, 'In the folder of your project. This adds one small file without secrets, which you commit.'),
        command(`envx login --server ${location.origin}\nenvx init --org ${org} --project ${proj}`),
        h('p', { class: 'small' }, h('a', { href: 'https://github.com/brittytino/envx#quick-start-your-repo', target: '_blank', rel: 'noopener' }, 'Install the envx command'), ' first if you don’t have it.')),
      step('3', 'Start your app with it', command('envx run -- npm run dev'), h('p', { class: 'muted small' }, 'Any command works, in any language.')),
      meta.org.personal || !isOrgAdmin(org) ? null : step('4', 'Invite the team', h('p', { class: 'muted' }, 'They get the same values the moment they join.'), linkBtn(`/o/${org}/admin/people`, 'People', 'people')));
  }

  function row(it) {
    const mine = own.values.find((v) => v.key === it.key);
    const val = h('button', { type: 'button', class: 'v', title: 'Show value' }, '••••••••••');
    let open = false;
    const toggle = () => { open = !open; val.textContent = open ? it.value || '(empty)' : '••••••••••'; val.classList.toggle('open', open); eye.setAttribute('aria-pressed', open); };
    const eye = iconBtn('eye', 'Show ' + it.key, toggle);
    eye.setAttribute('aria-pressed', 'false');
    val.onclick = toggle;
    const inherited = svc && it.scope === 'shared', late = it.due_at && it.due_at * 1000 < Date.now();
    return h('div', { class: 'var' }, h('span', { class: 'dot', 'aria-hidden': 'true' }, icon(kindOf(it.key, it.value))),
      h('div', { class: 'k' }, it.key, ' ', svc ? pill(inherited ? 'shared' : svc, inherited ? 'gray' : '') : null, mine ? [' ', h('button', { type: 'button', class: 'pill mine', title: 'You have your own value. Others don’t see it.', onclick: () => ownModal(it) }, 'you use your own')] : null),
      val,
      h('div', { class: 'acts' },
        eye, iconBtn('copy', 'Copy ' + it.key, () => copy(it.value, 'Value copied')),
        own.allowed ? iconBtn('user', 'Use my own value for ' + it.key, () => ownModal(it)) : null,
        canWrite && inherited ? iconBtn('branch', 'Override ' + it.key + ' for ' + svc, () => editModal({ ...it, scope: svc }, true)) : null,
        canWrite ? iconBtn('edit', 'Edit ' + it.key, () => editModal(it)) : null,
        iconBtn('history', 'History of ' + it.key, () => historyModal(it))),
      h('div', { class: 'meta' }, it.note ? h('span', { class: 'note' }, it.note) : null,
        it.flagged ? h('span', { class: 'warned' }, icon('warn'), 'Needs a new value: ' + it.flagged) : it.due_at ? h('span', { class: late ? 'warned' : '' }, late ? icon('warn') : null, (late ? 'New value was due ' : 'New value due ') + day(it.due_at)) : null,
        h('span', { title: `Version ${it.version}, by ${it.updated_by || 'unknown'}` }, (it.updated_by || 'unknown').split('@')[0] + ' · ', when(it.updated_at))));
  }

  function editModal(it, override, name) {
    const isNew = !it, adds = isNew || override;
    const key = h('input', { value: it ? it.key : name || '', readOnly: !isNew, placeholder: 'DATABASE_URL', autocapitalize: 'characters', spellcheck: 'false', class: 'mono' });
    const value = h('textarea', { spellcheck: 'false', autocomplete: 'off', class: 'mono' });
    value.value = it ? it.value : '';
    const shared = h('input', { type: 'checkbox' }), why = h('input', { placeholder: 'New key from Stripe', maxlength: 500 });
    const note = h('input', { value: (!adds && it.note) || '', placeholder: 'Where it comes from, who owns the account', maxlength: 500 });
    const every = pick([[0, 'No reminder'], [30, 'Every 30 days'], [60, 'Every 60 days'], [90, 'Every 90 days'], [180, 'Every 6 months'], [365, 'Every year'], ...(it?.rotate_days && ![30, 60, 90, 180, 365].includes(it.rotate_days) ? [[it.rotate_days, `Every ${it.rotate_days} days`]] : [])], (!adds && it.rotate_days) || 0);
    const flag = h('input', { type: 'checkbox', checked: !adds && !!it.flagged });
    const scopeName = isNew ? svc : scopeOf(it), direct = curEnv.can_write && !curEnv.approval;
    modal(isNew ? 'Add variable' : override ? `${it.key}, only for ${svc}` : it.key, h('div', null,
      isNew ? field('Name', key) : null, field('Value', value, '${OTHER_NAME} inserts the value of another variable.'),
      h('button', { type: 'button', class: 'sm ghost', onclick: () => { value.value = randomValue(); value.focus(); } }, icon('key'), 'Make a random one'),
      isNew && svc ? check('Shared with every service in this environment', shared) : null,
      !direct ? null : h('details', { open: !adds && !!(it.note || it.rotate_days || it.flagged) }, h('summary', null, 'Note and reminder'),
        field('Note', note, 'Everybody who can open this environment sees it.'), field('Remind the admins to replace it', every), adds ? null : check('Needs a new value now', flag)),
      curEnv.approval || !curEnv.can_write ? [h('p', { class: 'live-note small' }, 'A teammate has to approve this change.'), field('Why (the reviewer sees this)', why)] : null,
      h('p', { class: 'muted small' }, `Saving to ${curEnv.name} · ${scopeName || 'shared by all services'}`)),
    (close) => [
      adds ? null : h('button', { type: 'button', class: 'danger', onclick: () => { close(); delVar(it); } }, 'Delete'),
      h('span', { class: 'spacer' }),
      h('button', { type: 'button', onclick: close }, 'Cancel'),
      btn('Save', async () => {
        const target = isNew ? (svc && !shared.checked ? svc : '') : scopeName, k = key.value.trim();
        let r = null;
        if (adds || value.value !== it.value) r = await api('PUT', base, { env: curEnv.slug, service: target, set: { [k]: value.value }, note: why.value });
        if (direct) {
          const m = {};
          if (note.value !== ((!adds && it.note) || '')) m.note = note.value;
          if (+every.value !== ((!adds && it.rotate_days) || 0)) m.rotate_days = +every.value;
          if (!adds && flag.checked !== !!it.flagged && !(r && it.flagged)) m.flagged = flag.checked ? 'marked by ' + S.me.user.email : ''; // a new value clears the mark by itself
          if (Object.keys(m).length) await api('PATCH', base + '/meta', { env: curEnv.slug, service: target, key: k, ...m });
        }
        close(); saved(r, 'Saved'); after();
      }, 'primary')]);
  }

  // Your own value, on top of the team's. Only for you, only where the team allows it.
  function ownModal(it) {
    const mine = own.values.find((v) => v.key === it.key), value = h('textarea', { spellcheck: 'false', class: 'mono' });
    value.value = mine ? mine.value : it.value;
    const put = (body, msg) => async () => { await api('PUT', base + '/personal', { env: curEnv.slug, service: svc, set: {}, delete: [], ...body() }); close(); toast(msg); after(); };
    const close = modal('Your own ' + it.key, h('div', null, h('p', { class: 'muted' }, `Only you get this value when you run envx in ${curEnv.name}, for example for a database on your own computer. The team’s value stays as it is.`), field('Value, only for you', value)),
      (c) => [mine ? btn('Use the team’s value', put(() => ({ delete: [it.key] }), 'You use the team’s value again'), 'danger') : null, h('span', { class: 'spacer' }), h('button', { type: 'button', onclick: c }, 'Cancel'), btn('Save for me', put(() => ({ set: { [it.key]: value.value } }), 'Saved, only for you'), 'primary')]);
  }

  // Move variables one step along dev -> stage -> main. New ones are preselected; different values are a choice.
  const drift = () => api('GET', `${base}/drift?service=${enc(svc)}`);
  // The button says how many names the next environment doesn't have yet.
  async function pending() {
    const b = document.getElementById('promote'); if (!b || b.disabled) return;
    try {
      const d = await drift(); if (!d.envs.includes(next.slug)) return;
      const there = new Set(d.keys.filter((k) => k.present[next.slug]).map((k) => k.key));
      const n = items.filter((i) => i.scope === (svc || 'shared') && !there.has(i.key)).length;
      b.querySelector('.count')?.remove(); if (n) b.append(h('span', { class: 'count', title: `${n} not in ${next.name} yet` }, n));
    } catch { /* only a hint */ }
  }

  async function promoteModal(to) {
    const box = h('div', null, h('p', { class: 'muted' }, 'Comparing…'));
    let rows = [];
    const why = h('input', { placeholder: 'Release 2.4', maxlength: 500 });
    const go2 = h('button', { type: 'button', class: 'primary', disabled: true }, 'Promote');
    const count = () => { const on = rows.filter((r) => r.on.checked), n = on.length, open = on.filter((r) => r.own && !r.val.value).length; go2.disabled = !n || !!open; go2.textContent = open ? `${open} still ${open === 1 ? 'needs' : 'need'} a value` : n ? `Promote ${n} to ${to.name}` : 'Promote'; };
    const close = modal(`${curEnv.name} → ${to.name}`, box, (c) => [h('button', { type: 'button', onclick: c }, 'Cancel'), go2]);
    go2.onclick = async () => {
      go2.disabled = true;
      const set = Object.fromEntries(rows.filter((r) => r.on.checked).map((r) => [r.key, r.val.value]));
      try { const r = await api('PUT', base, { env: to.slug, service: svc, set, note: why.value }); close(); saved(r, 'Promoted to ' + to.name); if (!r.pending) nav(to.slug, svc); } catch (e) { fail(e); count(); }
    };
    try {
      const get = async (e) => (await api('GET', `${base}?env=${enc(e.slug)}&service=${enc(svc)}`)).secrets;
      // Without read access to the target we only know which names exist there, not their values.
      const seen = async () => (await drift()).keys.filter((k) => k.present[to.slug]).map((k) => ({ key: k.key, value: null }));
      const [a, b] = await Promise.all([get(curEnv), to.can_read ? get(to) : seen()]);
      const have = new Map(b.map((x) => [x.key, x.value]));
      rows = a.filter((x) => have.get(x.key) !== x.value).map((x) => {
        const isNew = !have.has(x.key), id = 'pr-' + x.key, own = isLive(to) && secretLike(x.key, x.value) && !x.value.includes('\n');
        const on = h('input', { type: 'checkbox', id, checked: isNew, onchange: count });
        const val = h('input', { class: 'mono', type: 'password', autocomplete: 'off', 'aria-label': 'Value of ' + x.key + ' in ' + to.name, value: own ? '' : x.value, placeholder: own ? `${to.name} needs its own` : '', oninput: count, onfocus: (e) => { e.target.type = 'text'; }, onblur: (e) => { e.target.type = 'password'; } });
        const multi = x.value.includes('\n'); // an <input> would drop the line breaks
        const same = own ? h('button', { type: 'button', class: 'sm ghost', onclick: () => { val.value = x.value; same.remove(); count(); } }, 'Use the same') : null;
        return { key: x.key, own, on, val: multi ? { value: x.value } : val, el: h('div', { class: 'promo' }, on, h('label', { for: id }, x.key, ' ', pill(isNew ? 'new' : to.can_read ? 'different value' : 'already there', isNew ? '' : 'gray')), h('div', { class: 'val' }, multi ? h('span', { class: 'muted small' }, 'Multi-line value, copied as it is') : [val, same])) };
      });
      box.replaceChildren(h('p', { class: 'muted small' }, `${svc || 'Shared'} variables. ` + (isLive(to) ? `Keys and passwords start empty, because ${to.name} should have its own. Then a leak in ${curEnv.name} can’t reach your real data.` : `Change a value here if ${to.name} needs its own.`)),
        rows.length ? h('div', null, rows.map((r) => r.el)) : h('p', null, `${to.name} already has everything from ${curEnv.name}.`),
        h('div', null, rows.length && (to.approval || !to.can_write) ? [h('p', { class: 'live-note small' }, `A teammate has to approve changes to ${to.name}.`), field('Why (the reviewer sees this)', why)] : null,
          svc ? h('p', { class: 'muted small' }, 'This moves only what belongs to ' + svc + '. ', linkTo(at(curEnv.slug, ''), 'Shared variables'), ' are promoted on their own.') : null));
      count();
    } catch (e) { box.replaceChildren(none('warn', e.message)); }
  }

  function delVar(it) {
    confirmBox('Delete ' + it.key + '?', `This removes it from ${curEnv.name} (${it.scope}). You can bring it back in History.`, 'Delete', async () => {
      saved(await api('PUT', base, { env: curEnv.slug, service: scopeOf(it), delete: [it.key] }), 'Deleted'); after();
    });
  }

  async function historyModal(it) {
    const box = h('div', null, h('p', { class: 'muted' }, 'Loading…'));
    const close = modal('History of ' + it.key, box);
    try {
      const r = await api('GET', `${base}/history?env=${enc(curEnv.slug)}&service=${enc(scopeOf(it))}&key=${enc(it.key)}`);
      box.replaceChildren(h('table', { class: 'list' }, h('thead', null, h('tr', null, ['Version', 'Change', 'Value', ''].map((x) => h('th', null, x)))),
        h('tbody', null, r.versions.map((v, i) => {
          let shown = false;
          const cell = v.value == null ? h('span', { class: 'muted' }, 'deleted') : h('button', { type: 'button', class: 'v', title: 'Show value' }, '••••••');
          if (v.value != null) cell.onclick = () => { shown = !shown; cell.textContent = shown ? v.value || '(empty)' : '••••••'; };
          return h('tr', null, h('td', null, v.version), h('td', null, v.action, h('div', { class: 'muted small' }, v.by + ' · ', when(v.at))), h('td', { class: 'mono wrapany' }, cell),
            h('td', { class: 'end' }, canWrite && i > 0 && v.value != null ? btn('Restore', async () => {
              saved(await api('POST', `${base}/rollback`, { env: curEnv.slug, service: scopeOf(it), key: it.key, version: v.version }), `${it.key} is back to version ${v.version}`); close(); after();
            }, 'sm') : null));
        }))),
        rank(meta.role) >= rank('admin') && r.versions.length > 1 ? h('p', { class: 'small muted', style: 'margin-top:1rem' }, 'Old values stay readable here. ', h('button', { type: 'button', class: 'linkish danger', onclick: () => confirmBox(`Forget the old values of ${it.key}?`, 'Only the current value stays. The old ones can’t be restored after that.', 'Forget them', async () => {
          const x = await api('POST', base + '/forget', { env: curEnv.slug, service: scopeOf(it), key: it.key }); toast(`${plural(x.removed, 'old version')} deleted`); close();
        }) }, 'Delete all old versions')) : '');
    } catch (e) { box.replaceChildren(none('warn', e.message)); }
  }

  function importModal(text) {
    const ta = h('textarea', { placeholder: 'DATABASE_URL=postgres://…\nAPI_KEY=…', class: 'mono', style: 'min-height:200px', spellcheck: 'false', 'aria-label': 'Contents of the .env file', value: text || '', oninput: () => look() });
    const ow = h('input', { type: 'checkbox' }), note = h('p', { class: 'small muted' });
    const file = h('input', { type: 'file', hidden: true, onchange: async () => { if (file.files[0]) { ta.value = await file.files[0].text(); look(); } } });
    const names = () => [...new Set([...ta.value.matchAll(/^\s*(?:export\s+)?([A-Za-z_]\w*)\s*=/gm)].map((m) => m[1]))];
    const look = () => {
      const n = names(), old = n.filter((k) => items.some((i) => i.key === k && (i.scope === 'shared' ? !svc : true)));
      note.textContent = n.length ? `${plural(n.length, 'variable')} found` + (old.length ? `, ${old.length} already here` : '') : `Goes into ${curEnv.name} · ${svc || 'shared'}.`;
    };
    look();
    modal('Add a .env file', h('div', null, h('div', { class: 'row', style: 'margin-bottom:.6rem' }, h('button', { type: 'button', onclick: () => file.click() }, icon('paste'), 'Choose a file'), h('span', { class: 'muted small' }, 'or paste it below'), file), ta, note, check('Overwrite values that are already here', ow),
      curEnv.approval ? h('p', { class: 'live-note small' }, 'A teammate has to approve this change.') : null),
      (close) => [h('button', { type: 'button', onclick: close }, 'Cancel'), btn('Import', async () => {
        const r = await api('POST', `${base}/import`, { env: curEnv.slug, service: svc, content: ta.value, overwrite: ow.checked });
        close(); saved(r, `${r.created.length} added, ${r.updated.length} updated` + (r.skipped ? `, ${r.skipped} left as they were` : '')); after();
      }, 'primary')]);
  }

  const needed = h('div');
  const gaps = async () => {
    let g; try { g = await api('GET', `${base}/check?env=${enc(curEnv.slug)}&service=${enc(svc)}`); } catch { return; } // hidden names: nothing to say
    const bad = Object.entries(g.wrong);
    needed.replaceChildren(...(g.missing.length || bad.length ? [h('p', { class: 'live-note small need' }, icon('warn'), h('span', null, g.missing.length ? ['The code needs ', g.missing.map((k, i) => [i ? ', ' : '', canSend(curEnv) ? h('button', { type: 'button', class: 'linkish mono', onclick: () => editModal(null, false, k) }, k) : h('b', { class: 'mono' }, k)]), `, and ${curEnv.name} doesn’t have ${g.missing.length === 1 ? 'it' : 'them'}. `] : null, bad.map(([k, why]) => `${k} ${why}. `)))] : []));
  };
  const toolbar = h('div', { class: 'row bar' + (curEnv.can_read ? '' : ' shut') },
    serviceSelect(meta, svc, (s) => nav(curEnv.slug, s)), h('div', { class: 'grow' }, search),
    btn('Copy all', async () => copy(await api('GET', `${base}/export?env=${enc(curEnv.slug)}&service=${enc(svc)}&format=env&personal=0`), 'Copied as a .env file'), '', 'copy', { title: 'Copy everything as a .env file', disabled: !curEnv.can_read }),
    h('button', { type: 'button', onclick: () => importModal(), disabled: !canSend(curEnv) }, icon('paste'), 'Add file'),
    h('button', { type: 'button', class: 'primary', onclick: () => editModal(null), disabled: !canSend(curEnv) }, icon('plus'), 'Add'));

  mount(layout(org, ...projectHead(org, proj, meta, ''), steps,
    curEnv.temporary ? h('p', { class: 'live-note small' }, `You have temporary access to ${curEnv.name}. It ends by itself.`) : null,
    isLive(curEnv) ? h('p', { class: 'live-note small' }, curEnv.name + ' is what your customers use. ', curEnv.approval ? 'Changes wait for a second person.' : rank(meta.role) >= rank('admin') && !meta.org.personal ? [linkTo(`/o/${org}/p/${proj}/settings`, 'Turn on approval'), ' so a second person checks every change.'] : null) : null,
    toolbar, needed, list,
    meta.services.length && !svc ? h('p', { class: 'muted small' }, 'Shared variables apply to every service. A service can override any of them.') : null));
  // drop a .env anywhere on the page
  if (canSend(curEnv) && curEnv.can_read) {
    const page = $app.firstChild;
    page.addEventListener('dragover', (e) => { e.preventDefault(); list.classList.add('drop'); });
    page.addEventListener('dragleave', (e) => { if (!e.relatedTarget) list.classList.remove('drop'); });
    page.addEventListener('drop', async (e) => { e.preventDefault(); list.classList.remove('drop'); const f = e.dataTransfer.files[0]; if (f) f.size > 1e6 ? toast('That file is too large for a .env', true) : importModal(await f.text()); });
  }
  await reload(); pending(); gaps();
  const add = query.get('add'), edit = query.get('edit');
  if (add || edit) history.replaceState(null, '', '#' + at(curEnv.slug, svc));
  if (add && canSend(curEnv)) editModal(null, false, add);
  const it = edit && canWrite && items.find((i) => i.key === edit && i.scope === (svc || 'shared'));
  if (it) editModal(it);
}

// ---------- asking for access to a locked environment ----------
function askModal(org, proj, meta, env) {
  const max = meta.org.max_access_hours || 72;
  const hours = pick([1, 4, 8, 24, 72, 168].filter((n) => n <= max).concat([1, 4, 8, 24, 72, 168].includes(max) || max > 168 ? [] : [max]).map((n) => [n, n < 48 ? plural(n, 'hour') : plural(n / 24, 'day')]), max >= 8 ? 8 : 1);
  const level = pick([['read', 'Read the values'], ['write', 'Read and change them']], 'read'), why = h('input', { placeholder: 'Checkout is down, I need the Stripe webhook secret', maxlength: 300 });
  const send = (emergency) => async () => {
    const r = await api('POST', `/orgs/${enc(org)}/projects/${enc(proj)}/grants`, { env: env.slug, level: level.value, hours: +hours.value, reason: why.value, emergency });
    close(); toast(r.status === 'active' ? `${env.name} is open for one hour. The admins were told.` : 'Sent. You get in as soon as somebody allows it.'); if (r.status === 'active') route();
  };
  const close = modal('Ask for ' + env.name, h('div', null, field('What do you need?', level), field('For how long?', hours), field('Why?', why, 'The admins see this, and it stays in the activity log.'),
    meta.org.emergency && rank(meta.role) >= rank('member') ? h('details', null, h('summary', null, 'It can’t wait'), h('p', { class: 'small' }, 'You can open it yourself for one hour. Every admin is told right away, with your reason.'), btn('Open it now', send(true), 'danger')) : null),
  (c) => [h('button', { type: 'button', onclick: c }, 'Cancel'), btn('Send request', send(false), 'primary')]);
}

// ---------- compare ----------
const KINDS = { url: 'an address', number: 'a number', bool: 'true or false', json: 'JSON' };
// What the code needs: envx warns when it is missing, and waits with starting a deployment.
function ruleModal(base, meta, svc, key, s, done) {
  const own = s && s.scope === (svc || 'shared'), all = h('input', { type: 'checkbox', checked: !!s && s.required.includes('*'), onchange: () => { for (const [e, b] of boxes) b.disabled = all.checked || !e.can_write; } });
  const boxes = meta.envs.map((e) => [e, h('input', { type: 'checkbox', checked: !!s && s.required.includes(e.slug), disabled: all.checked || !e.can_write })]);
  all.disabled = !meta.envs.every((e) => e.can_write);
  const kind = pick([['', 'Anything'], ...Object.entries(KINDS)], s?.kind || ''), about = h('input', { value: s?.about || '', maxlength: 300, placeholder: 'Payments. Ask Maya for access' }), example = h('input', { value: s?.example || '', maxlength: 200, placeholder: 'https://api.example.com', class: 'mono', spellcheck: 'false' });
  const put = (v, msg) => async () => { await api('PUT', base + '/specs', { service: svc, specs: [{ key, about: '', kind: '', example: '', required: [], ...v() }] }); close(); toast(msg); done(); };
  const close = modal('What the code needs: ' + key, h('div', null, h('fieldset', { class: 'plain' }, h('legend', null, 'Required in'), check('Every environment', all), boxes.map(([e, b]) => check(e.name, b))),
    s?.hidden ? h('p', { class: 'muted small' }, 'It is also required in an environment that you can’t open. That stays.') : null,
    field('The value has to be', kind), field('What is it for?', about), field('Example', example, 'Goes into .env.example. Never a real secret: everybody in the project sees it.'),
    svc ? h('p', { class: 'muted small' }, `This rule is only for ${svc}.`) : null),
  (c) => [own ? btn('Remove the rule', put(() => ({}), 'Rule removed'), 'danger') : null, h('span', { class: 'spacer' }), h('button', { type: 'button', onclick: c }, 'Cancel'),
    btn('Save', put(() => ({ required: all.checked ? ['*'] : boxes.filter(([, b]) => b.checked).map(([e]) => e.slug), kind: kind.value, about: about.value, example: example.value }), 'Saved'), 'primary')]);
}

async function pageCompare(org, proj, meta, query) {
  const svc = query.get('svc') || '';
  const base = `/orgs/${enc(org)}/projects/${enc(proj)}`;
  const [d, { specs, can_edit }] = await Promise.all([api('GET', `${base}/secrets/drift?service=${enc(svc)}`), api('GET', `${base}/specs?service=${enc(svc)}`)]);
  const rule = Object.fromEntries(specs.map((s) => [s.key, s])), needs = (k, e) => !!rule[k] && (rule[k].required.includes('*') || rule[k].required.includes(e));
  for (const s of specs) if (!d.keys.some((k) => k.key === s.key)) d.keys.push({ key: s.key, present: {} }); // required, and nowhere yet
  d.keys.sort((x, y) => x.key < y.key ? -1 : 1);
  const gaps = d.keys.reduce((n, k) => n + d.envs.filter((e) => needs(k.key, e) && !k.present[e]).length, 0), again = stay(() => pageCompare(org, proj, meta, query));
  const missing = d.keys.filter((k) => d.envs.some((e) => !k.present[e]));
  const only = query.get('only') === '1', by = Object.fromEntries(meta.envs.map((e) => [e.slug, e]));
  const url = (o, s) => `/o/${org}/p/${proj}/compare?svc=${enc(s ?? svc)}` + (o ? '&only=1' : '');
  const cell = (k, e) => k.present[e] ? h('td', { class: 'yes' }, icon('check'), h('span', { class: 'sr' }, 'set'))
    : h('td', { class: needs(k.key, e) ? 'gap' : null }, by[e] && canSend(by[e]) ? h('a', { class: 'add', href: `#/o/${org}/p/${proj}?env=${enc(e)}&svc=${enc(svc)}&add=${enc(k.key)}`, 'aria-label': `Add ${k.key} to ${by[e].name}` }, needs(k.key, e) ? 'Add, required' : 'Add') : h('span', { class: 'no' }, needs(k.key, e) ? 'required' : 'missing'));
  const said = (s) => [s.required.length ? 'required ' + (s.required.includes('*') ? 'everywhere' : 'in ' + s.required.map((e) => by[e]?.name || e).join(', ')) : '', KINDS[s.kind], s.about].filter(Boolean).join(' · ');
  const name = (k) => { const s = rule[k.key], text = s && h('span', { class: 'muted small rulenote' }, said(s)); return can_edit ? h('button', { type: 'button', class: 'rulebtn', title: 'Say what the code needs', onclick: () => ruleModal(base, meta, svc, k.key, s, again) }, h('span', null, k.key), text || h('span', { class: 'small rulenote hint' }, 'Set a rule')) : h('div', null, k.key, text); };
  const grid = d.keys.length ? h('div', { class: 'scroll' }, h('table', { class: 'matrix' },
    h('thead', null, h('tr', null, h('th', null, 'Variable'), d.envs.map((e) => h('th', null, by[e] ? by[e].name : e)))),
    h('tbody', null, (only ? missing : d.keys).map((k) => h('tr', null, h('td', null, name(k)), d.envs.map((e) => cell(k, e)))))))
    : scene('scale', 'Nothing to compare yet', 'Add variables to one environment and gaps in the others show up here.', linkBtn(`/o/${org}/p/${proj}`, 'Add variables', 'plus', 'primary'));
  mount(layout(org, ...projectHead(org, proj, meta, 'compare'),
    h('div', { class: 'row bar' }, h('p', { class: 'grow muted' }, !d.keys.length ? '' : missing.length ? `${plural(missing.length, 'variable')} missing somewhere. Values can differ, names shouldn’t.` : 'Every environment has the same names.', gaps ? h('b', { class: 'warned' }, ` ${plural(gaps, 'required value')} missing.`) : null),
      missing.length ? h('label', { class: 'check', style: 'margin:0' }, h('input', { type: 'checkbox', checked: only, onchange: (e) => go(url(e.target.checked)) }), 'Only missing') : null, serviceSelect(meta, svc, (s) => go(url(only, s)), 'Shared only')),
    grid));
}

// ---------- change requests ----------
async function reviewChange(org, proj, c, done) {
  const base = `/orgs/${enc(org)}/projects/${enc(proj)}/changes/${c.id}`;
  const d = await api('GET', base), note = h('input', { placeholder: 'Optional', maxlength: 500 });
  const masked = (v) => { let on = false; const b = h('button', { type: 'button', class: 'v', title: 'Show value' }, '••••••'); b.onclick = () => { on = !on; b.textContent = on ? v || '(empty)' : '••••••'; }; return b; };
  const cur = d.current || {}, rows = Object.entries(d.set || {}).map(([k, v]) => [h('b', { class: 'mono' }, k), !d.current ? '' : k in cur ? masked(cur[k]) : h('span', { class: 'muted' }, 'not set'), masked(v)])
    .concat([...(d.delete || []), ...(d.also_deletes || [])].map((k) => [h('b', { class: 'mono' }, k), k in cur ? masked(cur[k]) : '', h('span', { class: 'err' }, 'deleted')]));
  const act = (verb, force) => async () => {
    try { await api('POST', `${base}/${verb}`, { note: note.value, force: !!force }); } catch (e) {
      if (e.why !== 'stale') throw e;
      close(); return void confirmBox('Overwrite a newer value?', e.message + '.', 'Approve anyway', act('approve', true));
    }
    close(); toast(verb === 'approve' ? 'Approved and applied' : c.mine ? 'Withdrawn' : 'Declined'); countInbox(org, true); done();
  };
  const close = modal(c.mine ? 'Your change' : 'Change by ' + c.created_by, h('div', null, h('p', { class: 'muted' }, `${c.project ? c.project + ' · ' : ''}${c.env} · ${c.service || 'shared'}`), d.note ? h('p', { class: 'said' }, d.note) : null,
    d.stale && d.stale.length ? h('p', { class: 'live-note small' }, d.stale.join(', ') + ' changed after this was requested.') : null,
    table(['Variable', 'Now', 'New'], rows), c.can_review ? field('Note to the author', note) : null),
  (x) => [c.can_review || (c.mine && c.status === 'pending') ? btn(c.mine ? 'Withdraw' : 'Decline', act('reject'), 'danger') : null, c.can_review ? btn('Approve', act('approve'), 'primary') : h('button', { type: 'button', onclick: x }, 'Close')], true);
}
async function pageChanges(org, proj, meta) {
  const { changes } = await api('GET', `/orgs/${enc(org)}/projects/${enc(proj)}/changes`);
  mount(layout(org, ...projectHead(org, proj, meta, 'changes'),
    changes.length ? h('div', { class: 'items' }, changes.map((c) => h('div', { class: 'item' },
      h('div', { class: 'who' }, avatar(c.created_by, 'soft'), h('div', null, h('b', null, c.env, ' · ', c.service || 'shared'), h('div', { class: 'small mono wrapany' }, c.summary), c.note ? h('p', { class: 'said' }, c.note) : null, h('div', { class: 'muted small' }, c.created_by + ' · ', when(c.created_at),
        c.status === 'pending' ? null : [` · ${c.status === 'rejected' ? 'declined' : c.status} by ${c.reviewed_by}`, c.review_note ? `: ${c.review_note}` : '']))),
      h('div', { class: 'row' }, c.status === 'pending' ? btn(c.can_review ? 'Review' : 'View', () => reviewChange(org, proj, c, () => pageChanges(org, proj, meta)), c.can_review ? 'primary' : '') : pill(c.status === 'rejected' ? 'declined' : c.status, 'gray')))))
      : scene('clip', 'Nothing is waiting', 'When approval is on for an environment, changes wait here until a second person says yes. Main is a good place to start.', rank(meta.role) >= rank('admin') ? linkBtn(`/o/${org}/p/${proj}/settings`, 'Open settings') : null)));
}

// ---------- history: go back to any moment ----------
async function pageHistory(org, proj, meta, query) {
  const base = `/orgs/${enc(org)}/projects/${enc(proj)}/secrets`, svc = query.get('svc') || '';
  const env = meta.envs.find((e) => e.slug === query.get('env')) || meta.envs.find((e) => e.can_read) || meta.envs[0];
  const nav = (e, s) => go(`/o/${org}/p/${proj}/history?env=${enc(e)}&svc=${enc(s)}`), again = stay(() => pageHistory(org, proj, meta, query));
  const box = h('div');
  mount(layout(org, ...projectHead(org, proj, meta, 'history'), h('div', { class: 'flow' }, envSteps(meta.envs, env, (e) => nav(e, svc))), h('div', { class: 'row bar' }, serviceSelect(meta, svc, (s) => nav(env.slug, s))), box));
  if (!env.can_read) return void box.replaceChildren(scene('locked', env.name + ' is locked', `Only ${env.read_role}s can see its history.`, null, { photo: picture(env.slug, meta.envs.indexOf(env)).slice(0, -5) }));
  const q = `env=${enc(env.slug)}&service=${enc(svc)}`;
  const [{ moments }, { deleted }] = await Promise.all([api('GET', `${base}/timeline?${q}`), api('GET', `${base}/deleted?${q}`)]);
  if (!moments.length && !deleted.length) return void box.replaceChildren(scene('history', 'No history yet', 'Every time something is saved in ' + env.name + ', it shows up here. You can go back to any of these moments.', linkBtn(`/o/${org}/p/${proj}?env=${enc(env.slug)}&svc=${enc(svc)}`, 'Add variables', 'plus', 'primary')));
  const ACTION = { add: 'comes back', change: 'gets its old value', remove: 'is removed' };
  const goBack = (m) => async () => {
    const d = await api('POST', base + '/restore', { env: env.slug, service: svc, at: m.at, dry_run: true });
    if (!d.changes.length) return toast('Nothing would change');
    const close = modal('Go back to ' + exact(m.at), h('div', null, h('p', { class: 'muted' }, `${env.name} · ${svc || 'shared'}. ${plural(d.changes.length, 'variable')} would change${d.same ? `, ${d.same} stay as they are` : ''}. This becomes a new version, so you can go forward again.`),
      table(['Variable', 'What happens'], d.changes.map((c) => [h('b', { class: 'mono' }, c.key), ACTION[c.action] || c.action]))),
    (c) => [h('button', { type: 'button', onclick: c }, 'Cancel'), btn('Go back', async () => { const r = await api('POST', base + '/restore', { env: env.slug, service: svc, at: m.at, dry_run: false }); close(); saved(r, 'Restored'); again(); }, 'primary')]);
  };
  box.replaceChildren(
    section('Moments', 'Every time something was saved here. Pick one to put all values back to how they were right after it.', null,
      table(['When', 'Who', 'Changed', ''], moments.map((m, i) => [h('div', null, exact(m.at), h('div', { class: 'muted small' }, when(m.at))), m.by, plural(m.changes, 'variable'), i && canSend(env) ? btn('Go back to this', goBack(m), 'sm') : i ? '' : h('span', { class: 'muted small' }, 'now')]), ['history', 'Nothing was saved here yet.'])),
    deleted.length ? section('Deleted variables', 'They can come back with the value they had.', null, table(['Name', 'Deleted', ''], deleted.map((x) => [h('b', { class: 'mono' }, x.key), [x.deleted_by + ' · ', when(x.deleted_at)],
      canSend(env) ? btn('Bring back', async () => { saved(await api('POST', base + '/rollback', { env: env.slug, service: svc, key: x.key, version: x.version }), x.key + ' is back'); again(); }, 'sm') : ''])) ) : '');
}
