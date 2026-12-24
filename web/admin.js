'use strict';
/* The console: everything an organization's admins manage. */

const CONSOLE = [ // the sidebar shows these for admins, below Overview and Activity
  ['People', [['people', 'People', 'people'], ['groups', 'Groups', 'group'], ['access', 'Who can open what', 'access'], ['temporary', 'Temporary access', 'clock']]],
  ['Security', [['rules', 'Rules', 'shield'], ['tokens', 'Access tokens', 'key'], ['due', 'Values to replace', 'due'], ['breaches', 'Breaches', 'breach'], ['reviews', 'Access reviews', 'review']]],
  ['Setup', [['integrations', 'Integrations', 'plug'], ['trash', 'Trash', 'trash'], ['settings', 'Settings', 'gear']]],
];
const PERSONAL = ['tokens', 'due', 'breaches', 'integrations', 'trash']; // a personal workspace has no team to manage

// On a phone, the neighbours of a page are one tap away.
function chips(items, base, active) {
  if (!items.some(([k]) => k === active)) return null;
  const row = h('nav', { class: 'chips', 'aria-label': 'In this section' }, items.map(([k, t]) => h('a', { href: '#' + base + (k ? '/' + k : ''), class: k === active ? 'on' : '', 'aria-current': k === active ? 'page' : null }, t)));
  requestAnimationFrame(() => { const on = row.querySelector('.on'); if (on) row.scrollLeft = on.offsetLeft - 60; });
  return row;
}
function consolePage(org, active, title, sub, actions, ...body) {
  const personal = orgOf(org).personal, group = CONSOLE.map(([, items]) => items.filter(([k]) => !personal || PERSONAL.includes(k))).find((l) => l.some(([k]) => k === active)) || [];
  const ic = active === '' ? 'chart' : active === 'activity' ? 'activity' : (group.find(([k]) => k === active) || [])[2];
  const guide = GUIDE_PAGE[active], text = guide ? [sub ? sub + ' ' : null, guideLink(guide)] : sub;
  mount(layout(org, chips(group, `/o/${org}/admin`, active), pageHead(ic, title, text, actions), h('div', { class: 'pane' }, ...body)));
}
// The guide that explains a page.
const GUIDE_PAGE = { people: 'people', groups: 'people', access: 'people', temporary: 'people', rules: 'rules', tokens: 'ci', breaches: 'breaches', reviews: 'records', activity: 'records', integrations: 'hosting', trash: 'undo' };
const adm = (org, p) => `/o/${org}/admin/${p}`;

async function pageConsole(org, tab, id, query) {
  if (!isOrgAdmin(org)) return go(`/o/${org}/people`);
  const pages = { '': pageOverview, people: id ? pagePerson : pageMembers, groups: pageGroups, access: pageAccess, temporary: pageTemporary, rules: pageRules, tokens: pageTokens, due: pageDue, breaches: id ? pageBreach : pageBreaches, reviews: id ? pageReview : pageReviews, activity: pageActivity, integrations: pageIntegrations, trash: pageTrash, settings: pageOrgSettings };
  return pages[tab] ? pages[tab](org, id, query) : go(`/o/${org}/admin`);
}

// ---------- overview ----------
const CHECK_PAGE = { two_factor: 'people?show=no2fa', owners: 'people', idle_people: 'people?show=idle', token_owner: 'tokens', token_expiry: 'tokens', token_expiring: 'tokens', token_unused: 'tokens', flagged: 'due', rotation: 'due', delivery: 'integrations', stale: 'access' };
async function pageOverview(org, _, query) {
  const days = [7, 30, 90].includes(+query.get('days')) ? +query.get('days') : 30;
  const d = await api('GET', `/orgs/${enc(org)}/insights?days=${days}`), t = d.totals, personal = orgOf(org).personal;
  const range = h('div', { class: 'seg', role: 'group', 'aria-label': 'Period' }, [7, 30, 90].map((n) => h('button', { type: 'button', 'aria-pressed': String(n === days), onclick: () => go(`/o/${org}/admin?days=${n}`) }, `${n} days`)));
  const trend = (now, before) => (!before ? (now ? 'none in the period before' : '') : now === before ? 'same as before' : `${now > before ? '+' : '−'}${num(Math.abs(Math.round(((now - before) / before) * 100)))}% against the ${days} days before`);
  const bad = d.checks.filter((c) => !c.ok).sort((a, b) => 'hml'.indexOf(a.level[0]) - 'hml'.indexOf(b.level[0])), good = d.checks.filter((c) => c.ok);
  const LEVEL = { high: ['Do this first', 'bad'], medium: ['Worth fixing', 'warned'], low: ['When you have time', ''] };
  const shown = (c) => c.items.map((i) => h('li', null, i)).concat(c.count > c.items.length ? [h('li', { class: 'muted' }, `and ${c.count - c.items.length} more`)] : []);
  const rows = buckets(d.daily), used = t.reads || t.changes, per = days > 31 ? 'per week' : 'per day';
  const max = Math.max(1, ...d.projects.map((p) => p.human + p.machine)), top = Math.max(1, ...d.people.map((p) => p.changes));
  consolePage(org, '', 'Overview', null, range,
    h('div', { class: 'figs' }, figure('eye', num(t.reads), 'Times variables were read', trend(t.reads, t.reads_before), null, 'ink'), figure('edit', num(t.changes), 'Changes', trend(t.changes, t.changes_before), adm(org, 'activity')),
      personal ? null : figure('people', `${num(t.active_people)} of ${num(t.people)}`, 'People active', 'in this period', adm(org, 'people')), figure('code', num(t.variables), 'Variables', `in ${plural(t.projects, 'project')}`, '/o/' + org), personal ? figure('key', num(t.tokens), 'Access tokens', '', adm(org, 'tokens')) : null),
    section(bad.length ? 'What needs you' : 'Everything looks good', bad.length ? null : `${plural(good.length, 'check')} passed.`, null,
      h('div', { class: 'state' }, ring(good.length, d.checks.length), h('div', null, bad.map((c) => h('details', { class: 'finding' }, h('summary', null, h('span', { class: LEVEL[c.level][1] }, icon(c.level === 'low' ? 'log' : 'warn')), h('b', null, c.title), h('span', { class: 'muted small' }, LEVEL[c.level][0])),
        h('div', null, h('p', null, c.text), h('ul', null, shown(c)), CHECK_PAGE[c.id] ? linkBtn(adm(org, CHECK_PAGE[c.id]), 'Open', null, 'sm') : null))),
      good.length && bad.length ? h('details', { class: 'finding ok' }, h('summary', null, h('span', { class: 'yes' }, icon('check')), h('b', null, `${plural(good.length, 'check')} passed`)), h('ul', null, good.map((c) => h('li', null, c.title)))) : null, bad.length ? null : h('ul', null, good.map((c) => h('li', null, c.title)))))),
    used ? [h('div', { class: 'charts' }, columnChart(`Reads ${per}`, 'Every time somebody or something opened or pulled variables.', rows, ['human', 'machine']), columnChart(`Changes ${per}`, 'Saves, imports and restores. Only people can change values.', rows, ['changes'])),
      section('Projects', 'Sorted by use in this period.', h('div', { class: 'legend small' }, ['human', 'machine'].map((k) => h('span', null, h('i', { class: 'key ' + SERIES[k][1] }), SERIES[k][0]))),
        table(['Project', 'Reads', 'Changes', 'Variables', 'Last read'], d.projects.map((p) => [linkTo(`/o/${org}/p/${p.slug}`, p.name), meter([['s1', p.human], ['s2', p.machine]], max, `${p.human} by people, ${p.machine} by CI and servers`), num(p.changes), num(p.variables), when(p.last_read)]))),
      personal || !d.people.length ? null : section('Who changed most', null, null, table(['Person', 'Changes'], d.people.map((p) => [linkTo(adm(org, 'activity') + '?reads=0&actor=' + enc(p.actor), p.actor), meter([['s1', p.changes]], top)])))]
      : scene('pulse', 'No activity in this period', 'As soon as somebody runs envx or a deploy pulls variables, you see it here.'));
}

// ---------- people ----------
async function pageMembers(org, _, query) {
  const d = await api('GET', `/orgs/${enc(org)}`), again = stay(() => pageMembers(org, _, query));
  const find = h('input', { type: 'search', id: 'find', placeholder: 'Find a person', 'aria-label': 'Find a person', oninput: () => draw() });
  const idle = (m) => Date.now() / 1000 - m.last_active > 90 * 86400;
  const show = pick([['', 'Everyone'], ['no2fa', 'Without two-factor'], ['idle', 'Not active for 90 days'], ['guest', 'Guests'], ['admin', 'Admins and owners']], query.get('show') || '', { 'aria-label': 'Show', onchange: () => draw() });
  const keep = { no2fa: (m) => !m.two_factor && !m.sign_in.includes('sso'), idle, guest: (m) => m.role === 'guest', admin: (m) => rank(m.role) >= rank('admin') };
  const list = h('div', { class: 'members' }), bare = d.members.filter((m) => keep.no2fa(m) && !m.disabled);
  const draw = () => {
    const f = find.value.trim().toLowerCase(), rows = d.members.filter((m) => (!f || (m.name + ' ' + m.email).toLowerCase().includes(f)) && (!keep[show.value] || keep[show.value](m)));
    list.replaceChildren(table(['Person', 'Role', 'Two-factor', 'Groups', 'Last active', ''], rows.map((m) => [
      person(linkTo(adm(org, 'people/' + m.id), m.name || m.email), m.email, m.id === S.me.user.id ? [' ', pill('you', 'gray')] : null, m.disabled ? [' ', pill('disabled', 'gray')] : null),
      roleSelect(org, d.role, m, again), m.two_factor ? h('span', { class: 'yes' }, icon('check'), ' on') : m.sign_in.includes('sso') ? 'by single sign-on' : h('span', { class: 'warned' }, icon('warn'), 'off'), m.groups.join(', ') || '—', when(m.last_active), linkBtn(adm(org, 'people/' + m.id), 'Open', null, 'sm')]), ['people', 'Nobody matches.']));
  };
  draw();
  consolePage(org, 'people', 'People', `${plural(d.members.length, 'person', 'people')} in ${d.org.name}`, h('button', { type: 'button', class: 'primary', onclick: () => inviteModal(org, d, again) }, icon('plus'), 'Invite'),
    d.invites.length ? section('Invited, not here yet', null, null, table(['E-mail', 'Role', 'Expires', ''], d.invites.map((i) => [h('div', null, h('b', null, i.email), h('div', { class: 'muted small' }, 'by ' + (i.invited_by || 'somebody who left'))), i.role, until(i.expires_at), btn('Cancel', async () => { await api('DELETE', `/orgs/${enc(org)}/invites/${i.id}`); again(); }, 'sm')]))) : null,
    bare.length ? h('div', { class: 'nudge' }, h('span', { class: 'dot' }, icon('shield')), h('div', { class: 'grow' }, h('b', null, `${plural(bare.length, 'person works', 'people work')} without two-factor`), h('span', { class: 'muted' }, S.cfg.email ? 'One friendly e-mail explains why and how. It can go out once a week.' : 'You can ask for it from everybody under Rules.')),
      h('div', { class: 'row' }, S.cfg.email ? btn('Remind them', async () => { const r = await api('POST', `/orgs/${enc(org)}/remind-2fa`); toast(`Reminder sent to ${plural(r.sent, 'person', 'people')}`); }, 'sm', 'mail') : null, linkBtn(adm(org, 'rules'), 'Make it a rule', null, 'sm'))) : null,
    h('div', { class: 'row bar' }, h('div', { class: 'grow' }, find), show), list);
}
function roleSelect(org, mine, m, done) {
  if (m.role === 'owner' && mine !== 'owner') return m.role;
  return pick(rolesList.filter((r) => r !== 'owner' || mine === 'owner').map((r) => [r, r]), m.role, { class: 'sm', title: ROLE_HELP[m.role], 'aria-label': 'Role of ' + m.email, onchange: async (e) => {
    try { await api('PATCH', `/orgs/${enc(org)}/members/${m.id}`, { role: e.target.value }); m.role = e.target.value; toast('Saved'); if (m.id === S.me.user.id) await loadMe(); } catch (x) { fail(x); } done();
  } });
}
async function inviteModal(org, d, done) {
  const [{ groups }, { projects }] = await Promise.all([api('GET', `/orgs/${enc(org)}/groups`), api('GET', `/orgs/${enc(org)}/projects`)]);
  const mails = h('textarea', { placeholder: 'maya@acme.com\nleo@acme.com', style: 'min-height:90px' }), help = h('p', { class: 'hint' }, ROLE_HELP.member);
  const role = pick(rolesList.filter((r) => r !== 'owner' || d.role === 'owner'), 'member', { onchange: () => { help.textContent = ROLE_HELP[role.value]; } });
  const boxes = (list, label) => list.map((x) => { const c = h('input', { type: 'checkbox', value: x.id || x.slug }); return { c, el: check(label(x), c) }; });
  const gs = boxes(groups, (g) => g.name), ps = boxes(projects, (p) => p.name), as = pick(['viewer', 'member', 'admin'], 'member'), link = h('input', { type: 'checkbox', checked: !S.cfg.email, disabled: !S.cfg.email });
  const on = (l) => l.filter((x) => x.c.checked).map((x) => x.c.value);
  modal('Invite people', h('div', null, field('E-mail addresses', mails, 'One per line. Up to 100.'), field('Role', role), help,
    gs.length ? h('details', null, h('summary', null, 'Add them to groups'), gs.map((x) => x.el)) : null,
    ps.length ? h('details', null, h('summary', null, 'Give them more on single projects'), h('p', { class: 'hint' }, 'Guests see only what you choose here.'), field('Role in these projects', as), h('div', { class: 'picklist' }, ps.map((x) => x.el))) : null,
    S.cfg.email ? check('Give me the links instead of sending e-mail', link) : null),
  (close) => [h('button', { type: 'button', onclick: close }, 'Cancel'), btn('Invite', async () => {
    const r = await api('POST', `/orgs/${enc(org)}/invites`, { emails: mails.value.split(/[\s,;]+/).filter(Boolean), role: role.value, groups: on(gs), projects: Object.fromEntries(on(ps).map((s) => [s, as.value])), link: link.checked });
    close(); done();
    const links = r.invites.filter((i) => i.link);
    if (!links.length) return toast(`${plural(r.invites.length, 'invitation')} sent`);
    const text = links.length === 1 ? links[0].link : links.map((i) => i.email + '  ' + i.link).join('\n');
    secretBox('Send them their link', 'Each link works once, for seven days, and only for that address.', text);
  }, 'primary')]);
}

async function pagePerson(org, id, query) {
  const d = await api('GET', `/orgs/${enc(org)}/members/${enc(id)}`), m = d.person, again = stay(() => pagePerson(org, id, query)), self = m.id === S.me.user.id;
  const fact = (k, ...v) => h('div', null, h('dt', null, k), h('dd', null, ...v));
  const HOW = { password: 'password', github: 'GitHub', sso: 'single sign-on' };
  const places = Object.entries(d.seen.reduce((o, x) => { const k = `${x.project} · ${x.env} · ${x.service}`; (o[k] ||= []).push(x); return o; }, {}));
  consolePage(org, 'people', m.name || m.email, m.email, [linkBtn(adm(org, 'activity') + '?actor=' + enc(m.email), 'Activity', 'log'), h('button', { type: 'button', class: 'danger', onclick: () => (self ? leaveOrg(org, orgOf(org).name) : offboard(org, d)) }, self ? 'Leave' : 'Remove…')],
    h('dl', { class: 'facts' }, fact('Role', roleSelect(org, orgRole(org), m, again), h('span', { class: 'muted small block' }, ROLE_HELP[m.role])), fact('Two-factor', m.two_factor ? 'on' : h('span', { class: 'warned' }, icon('warn'), 'off')), fact('Signs in with', m.sign_in.map((x) => HOW[x] || x).join(', ') || '—'), fact('Groups', m.groups.join(', ') || '—'),
      fact('Last active', when(m.last_active)), fact('Joined', day(m.joined_at), m.invited_by ? h('span', { class: 'muted small block' }, 'invited by ' + m.invited_by) : null), fact('Signed in on', `${plural(d.browsers, 'browser')}, ${plural(d.terminals, 'terminal')}`), fact('Open changes', num(d.pending_changes))),
    section('What they can open', null, null, table(['Project', 'Role', 'Because of', 'Environments'], d.access.map((a) => [linkTo(`/o/${org}/p/${a.project}/settings`, a.name), a.role, a.via, h('div', { class: 'levels' }, a.envs.map((e) => h('span', { class: e.level === 'none' ? 'muted' : '' }, h('b', null, e.env), ' ', levelText[e.level] || e.level, e.temporary ? ' (temporary)' : '')))]), ['folder', 'No project yet.'])),
    d.tokens.length ? section('Tokens they answer for', null, null, table(['Token', 'Opens', 'Last used'], d.tokens.map((t) => [h('div', null, h('b', null, t.name), tokenIssues(t)), `${t.project} · ${t.env || 'every environment'}`, when(t.last_used)]))) : null,
    d.hosting_connections.length ? section('Hosting providers with their token', 'Replace the token when they leave.', null, h('p', null, d.hosting_connections.join(', '))) : null,
    d.apps.length ? section('Connected apps', null, null, table(['App', 'Can', 'Last used'], d.apps.map((a) => [a.name, appScopes(a), when(a.last_used || a.created_at)]))) : null,
    d.github_connections.length ? section('GitHub connections with their token', null, null, h('p', null, d.github_connections.join(', '))) : null,
    section('Values they know', d.seen.length ? `${plural(d.seen.length, 'value')} they saw or typed in, unchanged since. When they leave, these are the ones to replace.` : 'None that are still in use.', null,
      places.map(([k, xs]) => h('details', { class: 'finding' }, h('summary', null, h('b', null, k), h('span', { class: 'muted small' }, plural(xs.length, 'value'))), h('p', { class: 'mono small wrapany' }, xs.map((x) => x.key).join(', '))))));
}
// Taking somebody out: the two questions that matter are what happens to their tokens and to what they know.
function offboard(org, d) {
  const m = d.person, prod = d.seen.filter((x) => ['main', 'production'].includes(x.env)).length;
  const stop = h('input', { type: 'radio', name: 'tok', checked: true }), take = h('input', { type: 'radio', name: 'tok' }), flag = h('input', { type: 'checkbox', checked: true });
  modal('Remove ' + (m.name || m.email), h('div', null, h('p', null, 'They lose access right away. Their invites, open requests and temporary access are cancelled.'),
    d.tokens.length ? h('div', { role: 'radiogroup', 'aria-label': 'Their tokens' }, h('h3', null, `They created ${plural(d.tokens.length, 'token')}`), h('p', { class: 'muted small' }, d.tokens.map((t) => t.name).join(', ')),
      h('label', { class: 'check top' }, stop, h('span', null, 'Stop them', h('span', { class: 'muted small block' }, 'Safest. Whatever uses them needs a new token.'))), h('label', { class: 'check top' }, take, h('span', null, 'I take them over', h('span', { class: 'muted small block' }, 'Nothing breaks, but they may still have a copy.')))) : null,
    d.seen.length ? [h('h3', { style: 'margin-top:1rem' }, `They know ${plural(d.seen.length, 'value')}`), check(`Put them on the list of values to replace${prod ? ` (${prod} from main)` : ''}`, flag)] : null),
  (close) => [h('button', { type: 'button', onclick: close }, 'Cancel'), btn('Remove', async () => {
    const r = await api('DELETE', `/orgs/${enc(org)}/members/${m.id}?tokens=${stop.checked ? 'revoke' : 'keep'}${d.seen.length && flag.checked ? '&flag=1' : ''}`);
    close(); toast(`${m.email} is out`); go(r.flagged ? adm(org, 'due') : adm(org, 'people'));
  }, 'primary danger-solid')]);
}

// ---------- groups ----------
async function pageGroups(org) {
  const [{ groups }, d] = await Promise.all([api('GET', `/orgs/${enc(org)}/groups`), api('GET', `/orgs/${enc(org)}`)]), again = stay(() => pageGroups(org));
  const edit = (g) => {
    const n = h('input', { value: g ? g.name : '', placeholder: 'Backend', maxlength: 60 }), ext = h('input', { value: g ? g.external : '', placeholder: 'engineering-backend' }), inIt = new Set(g ? g.members.map((m) => m.id) : []);
    const box = d.members.map((m) => { const c = h('input', { type: 'checkbox', checked: inIt.has(m.id), value: m.id }); return { c, el: check(m.name ? `${m.name} (${m.email})` : m.email, c) }; });
    modal(g ? g.name : 'New group', h('div', null, field('Name', n), h('p', { class: 'label' }, 'Members'), h('div', { class: 'picklist' }, box.map((x) => x.el)), S.cfg.sso ? field('Filled from this group of ' + S.cfg.sso.name + ' (optional)', ext, 'People join and leave this group when they sign in.') : null),
      (close) => [g ? h('button', { type: 'button', class: 'danger', onclick: () => { close(); confirmBox('Delete ' + g.name + '?', 'Its members lose what the group gave them.', 'Delete', async () => { await api('DELETE', `/orgs/${enc(org)}/groups/${g.id}`); again(); }); } }, 'Delete') : null, h('span', { class: 'spacer' }), h('button', { type: 'button', onclick: close }, 'Cancel'), btn('Save', async () => {
        const body = { name: n.value, external: ext.value, members: box.filter((x) => x.c.checked).map((x) => x.c.value) };
        await (g ? api('PATCH', `/orgs/${enc(org)}/groups/${g.id}`, body) : api('POST', `/orgs/${enc(org)}/groups`, body)); close(); toast('Saved'); again();
      }, 'primary')]);
  };
  consolePage(org, 'groups', 'Groups', 'Give a whole team access to a project at once. Add a group to a project in its settings.', h('button', { type: 'button', class: 'primary', onclick: () => edit(null) }, icon('plus'), 'New group'),
    groups.length ? table(['Group', 'Members', 'Projects', ''], groups.map((g) => [h('div', null, h('b', null, g.name), g.external ? h('div', { class: 'muted small' }, 'filled from ' + g.external) : null), g.members.map((m) => m.name || m.email).join(', ') || '—', g.projects.map((p, i) => [i ? ', ' : '', linkTo(`/o/${org}/p/${p.project}/settings`, p.name), ` (${p.role})`]), h('button', { type: 'button', class: 'sm', onclick: () => edit(g) }, 'Edit')]))
      : scene('team', 'No groups yet', 'Useful from about ten people: “Backend”, “Contractors”, “On call”.', h('button', { type: 'button', class: 'primary', onclick: () => edit(null) }, icon('plus'), 'New group')));
}

// ---------- who can open what ----------
async function pageAccess(org) {
  const d = await api('GET', `/orgs/${enc(org)}/access`), list = h('div', { class: 'found-list' });
  const find = h('input', { type: 'search', id: 'find', placeholder: 'Find a person or project', 'aria-label': 'Find a person or project', oninput: () => draw() });
  const draw = () => {
    const f = find.value.trim().toLowerCase();
    const shown = d.projects.map((p) => ({ ...p, rows: p.name.toLowerCase().includes(f) ? p.people : p.people.filter((x) => (x.name + ' ' + x.email).toLowerCase().includes(f)) })).filter((p) => p.rows.length || p.name.toLowerCase().includes(f));
    list.replaceChildren(...shown.map((p, i) => h('details', { class: 'finding', open: !!f || i === 0 || d.projects.length < 4 }, h('summary', null, h('b', null, p.name), h('span', { class: 'muted small' }, plural(p.rows.length, 'person', 'people'), p.restricted ? ', only those who were added' : '')),
      h('div', { class: 'scroll' }, h('table', { class: 'matrix people' }, h('thead', null, h('tr', null, h('th', null, 'Person'), p.envs.map((e) => h('th', null, e.name)))), h('tbody', null, p.rows.map((x) => h('tr', null, h('td', null, linkTo(adm(org, 'people/' + x.id), x.name || x.email), h('div', { class: 'muted small' }, `${x.role}, ${x.via}`)), x.envs.map((e) => h('td', { class: e.level === 'none' ? 'no' : '' }, levelText[e.level] || e.level, e.temporary ? h('div', { class: 'muted small' }, 'temporary') : null))))))),
      h('p', null, linkTo(`/o/${org}/p/${p.slug}/settings`, 'Change this'))))); if (!shown.length) list.replaceChildren(scene('lens', 'Nothing matches', 'Try a part of the name, the e-mail address or the project.'));
  };
  draw();
  consolePage(org, 'access', 'Who can open what', 'What each person can really do, with roles, groups and temporary access counted in.', h('a', { class: 'btn', href: `/api/orgs/${enc(org)}/access?format=csv`, download: '' }, icon('down'), 'CSV'), h('div', { class: 'bar' }, find), list);
}

// ---------- temporary access ----------
async function pageTemporary(org) {
  const { grants } = await api('GET', `/orgs/${enc(org)}/grants`), again = stay(() => pageTemporary(org)), open = grants.filter((g) => ['pending', 'active'].includes(g.status)), old = grants.filter((g) => !open.includes(g));
  const rows = (l) => l.map((g) => [h('div', null, h('b', null, g.user), h('div', { class: 'said small' }, g.reason)), `${g.project} · ${g.env}`, g.level === 'write' ? 'read and change' : 'read', g.status === 'active' ? h('div', null, g.emergency ? h('span', { class: 'warned' }, icon('warn'), 'emergency, ') : null, 'ends ' + until(g.expires_at)) : g.status === 'pending' ? `asks for ${plural(g.hours, 'hour')}` : h('div', null, g.status === 'denied' ? 'declined' : g.status === 'revoked' ? 'ended early' : g.status, g.emergency ? ', emergency' : '', h('div', { class: 'muted small' }, g.decided_by ? g.decided_by + ' · ' : '', when(g.decided_at || g.created_at))), h('div', { class: 'row tight' }, grantButtons(org, g, again))]);
  consolePage(org, 'temporary', 'Temporary access', 'People can ask for a locked environment for a few hours. It ends by itself.', null,
    open.length ? table(['Who and why', 'Where', 'Can', 'State', ''], rows(open)) : scene('pass', 'Nobody has temporary access', 'Developers find “Ask for access” on every environment that is locked for them.'),
    old.length ? section('Earlier', null, null, table(['Who and why', 'Where', 'Could', 'State', ''], rows(old))) : null);
}

// ---------- rules ----------
async function pageRules(org) {
  const { policy, your_ip } = await api('GET', `/orgs/${enc(org)}/policy`), get = {};
  const rule = (key, title, text, input, read) => { get[key] = read; return h('div', { class: 'rule' }, h('div', null, h('label', { for: input.id = 'r-' + key }, title), h('p', { class: 'muted small' }, text)), h('div', { class: 'ctl' }, input)); };
  const yes = (k, t, x) => { const c = h('input', { type: 'checkbox', class: 'switch', role: 'switch', checked: policy[k] }); return rule(k, t, x, c, () => c.checked); };
  const n = (k, t, x, opts) => { const v = policy[k] || 0, s = pick(opts.some(([a]) => a === v) ? opts : [...opts, [v, String(v)]], v); return rule(k, t, x, s, () => +s.value); };
  const lines = (k, t, x, ph) => { const a = h('textarea', { class: 'mono', placeholder: ph, style: 'min-height:74px' }); a.value = (policy[k] || []).join('\n'); return rule(k, t, x, a, () => a.value.split(/[\s,]+/).filter(Boolean)); };
  const flip = (k, t, x) => { const c = h('input', { type: 'checkbox', class: 'switch', role: 'switch', checked: !policy[k] }); return rule(k, t, x, c, () => !c.checked); };
  const D = (l, zero) => [[0, zero], ...l.map((x) => [x, x % 365 === 0 ? plural(x / 365, 'year') : plural(x, 'day')])];
  const create = pick([['member', 'Members and admins'], ['admin', 'Admins only']], policy.project_create || 'member');
  const aiBox = pick([['', 'Each person decides'], ['names', 'Names only, never values'], ['off', 'Not allowed']], policy.ai_apps || ''), ai = rule('ai_apps', 'Claude and other AI apps', 'What apps that people connect to their account can reach here. It counts right away, for connections that exist too.', aiBox, () => aiBox.value);
  const save = btn('Save rules', async () => { await api('PUT', `/orgs/${enc(org)}/policy`, Object.fromEntries(Object.entries(get).map(([k, f]) => [k, f()]))); toast('Saved. They apply from now on.'); }, 'primary');
  consolePage(org, 'rules', 'Rules', 'They apply to everybody here, in every project, from the moment you save.', null,
    section('Signing in', null, null, yes('require_2fa', 'Everybody needs two-factor', 'People without it can sign in, but can’t open this organization until they set it up. Single sign-on counts.'),
      S.cfg.sso || policy.sso_only ? yes('sso_only', 'Single sign-on only', 'Owners with two-factor can still get in another way, in case your sign-in service is down.') : null,
      n('session_hours', 'Sign in again on the web', 'How long a browser stays signed in.', [[0, 'After 30 days'], [8, 'Every 8 hours'], [24, 'Every day'], [168, 'Every week']]), n('cli_days', 'Sign in again in the terminal', 'How long the envx command stays signed in.', D([7, 30, 90], 'No limit')),
      lines('allowed_ips', 'Only from these networks', `For people and tokens, CI included. Leave it empty for no limit. Your address is ${your_ip}.`, '203.0.113.0/24'), lines('email_domains', 'Only invite these e-mail domains', 'Leave it empty to allow every address.', 'acme.com')),
    section('Production', null, null, yes('main_approval', 'Main always needs a second person', 'In every project. Only an owner can turn this off again.'), yes('strict_approval', 'The second person must be independent', 'They need a confirmed e-mail address, and can’t be somebody the author invited.'),
      yes('hide_names', 'Hide the names of locked variables', 'People who can’t open an environment don’t see what is in it either.'), yes('emergency', 'Emergency access', 'A member can open a locked environment for one hour without waiting. All admins are told. Only an owner can turn this on.'), n('max_access_hours', 'Longest temporary access', 'The most somebody can ask for.', [[8, '8 hours'], [24, '1 day'], [0, '3 days'], [168, '7 days']])),
    section('Values and tokens', null, null, n('rotate_days', 'Remind admins about old values', 'Values older than this show up in “Values to replace”.', D([90, 180, 365], 'Never')), n('token_max_days', 'Tokens must expire', 'Applies to new tokens.', D([30, 90, 180, 365], 'No')), n('history_days', 'Forget replaced values', 'Old versions can’t be restored after this. Only an owner can shorten it.', D([30, 90, 365], 'Never')),
      ai,
      flip('no_personal', 'Developers can have their own values in dev', 'For example a database on their own computer. Never in main.'), rule('project_create', 'Who can create projects', 'Whoever creates a project is its admin.', create, () => create.value)),
    section('Activity log', null, null, n('audit_days', 'Keep changes', 'Who changed what.', D([365, 730, 1825], 'Forever')), n('read_days', 'Keep reads', 'Who opened or pulled what. These are most of the log.', D([90, 180, 730], '1 year'))),
    h('div', { class: 'savebar' }, save));
}

// ---------- tokens ----------
async function pageTokens(org) {
  const [{ tokens }, trusts] = await Promise.all([api('GET', `/orgs/${enc(org)}/tokens`), api('GET', `/orgs/${enc(org)}/trusts`).then((x) => x.trusts).catch(() => [])]), again = stay(() => pageTokens(org)), box = h('div');
  const only = h('input', { type: 'checkbox', onchange: () => draw() }), odd = tokens.filter((t) => t.issues.length).length;
  const draw = () => box.replaceChildren(table(['Token', 'Opens', 'Answers for it', 'Last used', 'Expires', ''], tokens.filter((t) => !only.checked || t.issues.length).map((t) => [h('div', null, h('b', null, t.name), tokenIssues(t)), h('div', null, linkTo(`/o/${org}/p/${t.project}/settings`, t.project), h('div', { class: 'muted small' }, `${t.env || 'every environment'} · ${t.service || 'every service'}`)), t.owner || 'nobody', h('div', null, when(t.last_used), t.last_ip ? h('div', { class: 'muted small' }, t.last_ip) : null), t.expires_at ? until(t.expires_at) : 'never', h('button', { type: 'button', class: 'sm danger', onclick: () => revokeToken(`/orgs/${enc(org)}/tokens/${t.id}`, t, again) }, 'Revoke')]), ['key', 'No tokens. Create one in the settings of a project.']));
  draw();
  consolePage(org, 'tokens', 'Access tokens', 'What servers and CI use to read variables, across all projects.', null, odd ? h('div', { class: 'bar' }, check(`Only the ${odd} that need attention`, only)) : null, box,
    section('CI that gets in without a token', 'These repositories prove who they are. Manage them in the settings of each project.', null, table(['Repo', 'Opens', 'Allowed by', 'Last used'], trusts.map((t) => [h('b', { class: 'mono' }, t.repo, t.ref ? h('span', { class: 'muted' }, ' ' + t.ref) : ''), [linkTo(`/o/${org}/p/${t.project}/settings`, t.project), ` · ${t.env}`], t.created_by, when(t.last_used)]), ['git', 'None yet.'])));
}

// ---------- values to replace ----------
async function pageDue(org) {
  const { values } = await api('GET', `/orgs/${enc(org)}/due`);
  consolePage(org, 'due', 'Values to replace', 'Create a new key at the provider, save it here, and it leaves this list by itself.', null,
    values.length ? table(['Variable', 'Where', 'Why', 'Last set', ''], values.map((v) => [h('b', { class: 'mono wrapany' }, v.key), `${v.project} · ${v.env} · ${v.service}`, h('span', { class: 'warned' }, icon('warn'), v.why), [v.set_by + ' · ', when(v.set_at)], linkBtn(`/o/${org}/p/${v.project}?env=${enc(v.env)}&svc=${enc(v.service === 'shared' ? '' : v.service)}&edit=${enc(v.key)}`, 'Replace', null, 'sm')]))
      : scene('key', 'Nothing to replace', 'Values land here when somebody who knew them leaves, when a reminder is due, or when they are older than your rules allow.', linkBtn(adm(org, 'rules'), 'Open rules')));
}

// ---------- breaches: a provider was broken into, what did it have? ----------
const left = (b) => b.open ? pill(`${b.open} to replace`, 'red') : pill('all replaced', 'green');
async function pageBreaches(org) {
  const { incidents, sources } = await api('GET', `/orgs/${enc(org)}/incidents`);
  const open = incidents.filter((b) => !b.closed_at), closed = incidents.filter((b) => b.closed_at);
  const row = (b) => [h('b', null, b.title), `${b.done} of ${plural(b.done + b.open, 'variable')} replaced` + (b.skipped ? `, ${b.skipped} don’t matter` : ''), [b.opened_by + ' · ', when(b.opened_at)], b.closed_at ? h('span', { class: 'muted small' }, 'closed') : left(b), linkBtn(adm(org, 'breaches/' + b.id), 'Open', null, 'sm')];
  const heads = ['What happened', 'Progress', 'Started by', '', ''], start = btn('Start a list', () => breachModal(org, sources), 'primary', 'plus');
  consolePage(org, 'breaches', 'Breaches', 'A provider was hacked, or a key leaked. envx lists what they had and shows what you have replaced.', incidents.length ? start : null,
    incidents.length ? null : scene('shield', 'No breaches', sources.length ? 'If one of your providers has a security problem, start a list here. envx knows which variables it sent there.' : 'If a service you use has a security problem, start a list here. envx finds the variables by their name.', start),
    open.length ? table(heads, open.map(row)) : null,
    closed.length ? section('Closed', null, null, table(heads, closed.map(row))) : null);
}

const goneNote = (i) => i.gone ? (i.gone === 'trash' ? ' · in the trash' : ' · deleted in envx') : '';
const hiddenNote = (n) => n ? h('p', { class: 'muted small' }, `${plural(n, 'variable')} in environments that you can’t open. An owner sees ${n === 1 ? 'its name' : 'their names'}.`) : '';
function breachModal(org, sources) {
  const from = pick([...sources.map((s) => [s.id, `${s.name}: everything envx sent there (${s.variables})`]), ['', 'Another service: find variables by name']], sources[0]?.id || '', { onchange: () => look() });
  const words = h('input', { placeholder: 'stripe', maxlength: 200, spellcheck: 'false', autocapitalize: 'off', oninput: () => { clearTimeout(t); t = setTimeout(look, 350); } });
  const title = h('input', { placeholder: 'For example: Vercel, December', maxlength: 100 }), note = h('input', { placeholder: 'Link to their announcement', maxlength: 500 });
  const by = field('Words in the name or note', words, 'Several words find variables with any of them.'), found = h('div', { class: 'found', 'aria-live': 'polite' });
  let t, n = 0;
  const ask = (more) => api('POST', `/orgs/${enc(org)}/incidents`, { provider: from.value, words: from.value ? '' : words.value.trim(), ...more });
  const look = async () => {
    by.hidden = !!from.value; const mine = ++n; ok.disabled = true;
    if (!from.value && words.value.trim().length < 2) return found.replaceChildren(h('p', { class: 'muted small' }, 'Type at least two letters.'));
    try {
      const { items, hidden } = await ask({ preview: true }); if (mine !== n) return;
      ok.disabled = !items.length && !hidden; const secret = items.filter((i) => i.secret).length;
      found.replaceChildren(items.length ? h('div', null, h('p', { class: 'small' }, h('b', null, plural(items.length, 'variable')), secret < items.length ? `, ${secret} of them look secret` : ''),
        h('ul', { class: 'names' }, items.slice(0, 60).map((i) => h('li', null, h('b', { class: 'mono wrapany' }, i.key), h('span', { class: 'muted small' }, ` ${i.project} · ${i.env} · ${i.service}`, goneNote(i)))), items.length > 60 ? h('li', { class: 'muted small' }, `and ${items.length - 60} more`) : null)) : hidden ? '' : none('search', 'No variables found.'), hiddenNote(hidden));
    } catch (e) { if (mine === n) found.replaceChildren(none('warn', e.message)); }
  };
  const ok = btn('Start the list', async () => { const r = await ask({ title: title.value, note: note.value }); close(); toast(`${plural(r.variables, 'variable')} to replace`); go(adm(org, 'breaches/' + r.id)); }, 'primary', null, { disabled: true });
  const close = modal('What happened?', h('div', null, field('Who had a problem?', from), by, found, field('Title', title), field('Note', note, 'The other admins see this.')), (c) => [h('button', { type: 'button', onclick: c }, 'Cancel'), ok]);
  look();
}

async function pageBreach(org, id) {
  const base = `/orgs/${enc(org)}/incidents/${enc(id)}`, { incident: b, items, hidden } = await api('GET', base), again = stay(() => pageBreach(org, id));
  const mark = (ids, how) => async () => { await api('PATCH', base, { [how]: ids }); again(); };
  const of = (state) => items.filter((i) => i.state === state), open = of('open').sort((x, y) => y.secret - x.secret), plain = open.filter((i) => !i.secret), total = b.open + b.done;
  const place = (i) => `${i.project} · ${i.env} · ${i.service}` + goneNote(i), replace = (i) => i.gone ? '' : linkBtn(`/o/${org}/p/${i.project}?env=${enc(i.env)}&svc=${enc(i.service === 'shared' ? '' : i.service)}&edit=${enc(i.key)}`, 'Replace', null, 'sm');
  const finish = () => b.open ? confirmBox('Close this list?', `${plural(b.open, 'variable')} still ${b.open === 1 ? 'has' : 'have'} the old value. ${b.open === 1 ? 'It stays' : 'They stay'} in “Values to replace”.`, 'Close it', done) : done();
  const done = async () => { await api('POST', base + '/close'); toast('Closed'); again(); };
  consolePage(org, 'breaches', b.title, `${b.provider ? 'Everything envx sent there.' : `Variables with “${b.words}” in the name or note.`} Started by ${b.opened_by}, ${ago(b.opened_at)}.`, b.closed_at ? pill('closed', 'gray') : btn('Close the list', finish),
    b.note ? h('p', { class: 'said wrapany' }, b.note) : null,
    total ? h('div', { class: 'progress' }, h('progress', { max: total, value: b.done, 'aria-label': 'Replaced' }), h('span', null, `${b.done} of ${total} replaced`)) : null,
    hiddenNote(hidden),
    open.some((i) => i.gone) ? h('p', { class: 'muted small' }, 'Some are not in envx any more, but the provider may still have them. Switch the old key off there, then choose “Doesn’t matter”.') : null,
    open.length ? section('To replace', 'Make a new key at the provider first, save it here, then switch the old one off there.', !b.closed_at && plain.length ? btn(`Skip ${plain.length} that ${plain.length === 1 ? 'isn’t' : 'aren’t'} secret`, () => confirmBox('Skip what doesn’t look secret?', plain.map((i) => i.key).slice(0, 30).join(', ') + (plain.length > 30 ? ' …' : ''), 'Skip them', mark(plain.map((i) => i.id), 'skip'))) : null,
      table(['Variable', 'Where', '', ''], open.map((i) => [h('b', { class: 'mono wrapany' }, i.key), place(i), i.secret ? '' : h('span', { class: 'muted small' }, 'doesn’t look secret'), h('div', { class: 'row' }, b.closed_at ? null : btn('Doesn’t matter', mark([i.id], 'skip'), 'sm ghost'), replace(i))])))
      : b.open ? null : scene('done', 'Everything is replaced', 'Switch the old keys off at the provider, if you haven’t yet.'),
    b.done ? section('Replaced', null, null, table(['Variable', 'Where', ''], of('done').map((i) => [h('b', { class: 'mono wrapany' }, i.key), place(i), icon('check')]))) : null,
    b.skipped ? section('Doesn’t matter', null, null, table(['Variable', 'Where', ''], of('skipped').map((i) => [h('b', { class: 'mono wrapany' }, i.key), place(i), b.closed_at ? '' : btn('Put it back', mark([i.id], 'back'), 'sm')]))) : null);
}

// ---------- activity ----------
const ACTS = { 'secrets.pull': 'pulled variables', 'secrets.view': 'opened variables', 'secrets.history': 'looked at old values', 'secrets.update': 'changed variables', 'secrets.import': 'imported variables', 'secrets.rollback': 'restored a variable', 'secrets.restore': 'went back in time', 'secrets.describe': 'edited a note or reminder', 'secrets.forget': 'deleted old versions', 'secrets.personal': 'changed their own values',
  'change.request': 'asked for a change', 'change.approve': 'approved a change', 'change.reject': 'declined a change', 'change.view': 'opened a change', 'member.invite': 'invited', 'member.invite.cancel': 'cancelled an invite', 'member.join': 'joined', 'member.role': 'changed a role', 'member.remove': 'removed a person', 'access.request': 'asked for access', 'access.approve': 'allowed access', 'access.deny': 'declined access', 'access.revoke': 'ended access', 'access.emergency': 'used emergency access',
  'token.create': 'created a token', 'token.revoke': 'revoked a token', 'token.expiring': 'token expires soon', 'trust.create': 'allowed a CI repo', 'trust.delete': 'removed a CI repo', 'project.create': 'created a project', 'project.update': 'changed a project', 'project.delete': 'deleted a project', 'project.access': 'changed who can open a project', 'project.rotate': 'made a new encryption key', 'env.create': 'added an environment', 'env.update': 'changed an environment', 'env.access': 'changed the rules of an environment', 'env.delete': 'deleted an environment', 'service.create': 'added a service', 'service.update': 'changed a service', 'service.delete': 'deleted a service',
  'incident.open': 'opened a breach list', 'incident.close': 'closed a breach list', 'incident.skip': 'decided what matters after a breach', 'spec.update': 'changed which variables are required',
  'policy.update': 'changed the rules', 'group.create': 'created a group', 'group.update': 'changed a group', 'group.delete': 'deleted a group', 'audit.export': 'exported the log', 'audit.verify': 'checked the log', 'audit.trim': 'deleted old events', 'rotation.due': 'values are due', 'review.start': 'started an access review', 'review.finish': 'finished an access review', 'evidence.export': 'downloaded evidence', 'org.create': 'created the organization', 'org.rename': 'renamed the organization', 'trash.restore': 'restored from the trash', 'trash.purge': 'deleted for good', 'hook.create': 'added a webhook', 'hook.delete': 'removed a webhook',
  'user.login': 'signed in', 'user.login.failed': 'failed to sign in', 'cli.login': 'signed in on a terminal', 'github.connect': 'connected GitHub', 'github.disconnect': 'disconnected GitHub', 'webhook.create': 'added a webhook', 'webhook.delete': 'removed a webhook',
  'trust.refused': 'turned a CI job away', 'trust.use': 'let a CI job in', 'project.key.rotate': 'made a new encryption key', 'review.cancel': 'cancelled an access review', 'review.export': 'downloaded an access review', 'access.export': 'downloaded who can open what', 'org.delete': 'deleted the organization', 'group.sync': 'updated groups from single sign-on',
  'hook.broken': 'a webhook stopped working', 'hook.gap': 'the log stream has a gap', 'hook.lost': 'a message could not be delivered', 'github.sync': 'updated GitHub secrets', 'github.sync.start': 'sent variables to GitHub', 'github.sync.failed': 'could not update GitHub', 'github.sync.recovered': 'GitHub works again', 'github.renamed': 'the GitHub repository moved', 'github.target': 'chose what goes to GitHub', 'github.target.update': 'changed what goes to GitHub', 'github.target.delete': 'stopped copying to GitHub', 'github.cleanup': 'cleaned up in GitHub',
  'user.signup': 'created an account', 'user.session.end': 'signed a device out', 'user.password.change': 'changed their password', 'user.password.reset': 'reset their password', 'user.password.link': 'made a password link', 'user.2fa.enable': 'turned on two-factor', 'user.2fa.codes': 'made new recovery codes', 'member.remind': 'reminded people about two-factor', 'user.2fa.disable': 'turned off two-factor', 'user.2fa.reset': 'reset two-factor', 'user.signin.reset': 'reset how somebody signs in', 'user.identity.connect': 'connected a sign-in', 'user.identity.disconnect': 'removed a sign-in',
  'user.admin': 'became server admin', 'user.admin.add': 'made a server admin', 'user.admin.remove': 'took away server admin', 'user.disable': 'disabled an account', 'user.enable': 'enabled an account', 'user.delete': 'deleted an account', 'sso.update': 'changed single sign-on', 'sso.delete': 'turned off single sign-on', 'server.settings': 'changed the server settings', 'server.backup': 'made a backup', 'server.restore': 'restored a backup', 'server.key.rotate': 'made a new master key', 'server.mail': 'changed the e-mail settings', 'server.github_login': 'changed GitHub sign-in',
  'app.connect': 'connected an app', 'app.disconnect': 'disconnected an app', 'app.revoked': 'an app was cut off', 'hosting.connect': 'connected a hosting provider', 'hosting.disconnect': 'disconnected a hosting provider', 'hosting.token': 'replaced a hosting token', 'hosting.update': 'changed what goes to a provider', 'hosting.replace': 'took over variables at a provider', 'hosting.sync': 'updated a hosting provider', 'hosting.sync.failed': 'could not update a provider', 'hosting.sync.recovered': 'the provider works again', 'hosting.sync.held': 'a deployment waits for a variable' };
const eventRows = (events) => events.map((e) => [h('span', { title: exact(e.at) }, ago(e.at)), h('div', null, h('span', null, e.actor === 'envx' ? 'envx itself' : e.actor.replace(/^token:/, 'token ')), e.ip ? h('div', { class: 'muted small' }, e.ip) : null), h('span', { title: e.action }, ACTS[e.action] || e.action), h('div', { class: 'small wrapany' }, e.project ? h('b', null, e.project + ' ') : null, e.target, e.detail ? h('div', { class: 'muted' }, e.detail) : null)]);
async function pageActivity(org, _, query) {
  const [{ projects }] = await Promise.all([api('GET', `/orgs/${enc(org)}/projects`)]);
  const val = (k) => query.get(k) || '';
  const q = h('input', { type: 'search', id: 'find', placeholder: 'Find a variable, person or place', 'aria-label': 'Find in the log', value: val('q') }), actor = h('input', { type: 'email', placeholder: 'maya@acme.com', value: val('actor') });
  const what = pick([['', 'Everything'], ...WORK.map((k) => ['kind:' + k.kind, k.label]), ['access', 'Only temporary access'], ['project', 'Only projects'], ['env', 'Only environments'], ['policy', 'Only rules'], ['github', 'Only GitHub'], ['hosting', 'Only hosting providers'], ['incident', 'Only breaches'], ['trash', 'Only the trash']], val('kind') ? 'kind:' + val('kind') : val('action'));
  const proj = pick([['', 'Every project'], ...projects.map((p) => [p.slug, p.name])], val('project')), from = h('input', { type: 'date', value: val('from') }), to = h('input', { type: 'date', value: val('to') }), noReads = h('input', { type: 'checkbox', checked: val('reads') === '0' });
  const state = () => { const s = new URLSearchParams(); for (const [k, e] of Object.entries({ q, actor, action: what, project: proj, from, to })) if (e.value.trim()) { if (e.value.startsWith('kind:')) s.set('kind', e.value.slice(5)); else s.set(k, e.value.trim()); } if (noReads.checked) s.set('reads', '0'); return s; };
  const ask = () => { const s = state(); for (const [k, add] of [['from', 0], ['to', 1]]) if (s.get(k)) { const d = new Date(s.get(k) + 'T00:00'); d.setDate(d.getDate() + add); s.set(k, Math.floor(d / 1000)); } return s; };
  const body = h('tbody'), more = h('div', { style: 'margin-top:1rem' }), files = h('div', { class: 'row' }), log = section('The log', 'Every single event, newest first.', files), numbers = h('div', { class: 'numbers' });
  let last = 0, turn = 0, days = [7, 90].includes(+val('days')) ? +val('days') : 30;
  const keepUrl = () => { const s = state(); if (days !== 30) s.set('days', days); history.replaceState(null, '', '#' + adm(org, 'activity') + (s.size ? '?' + s : '')); };
  const only = (el, v) => { [q, actor, what, proj, from, to].forEach((x) => { x.value = ''; }); noReads.checked = false; el.value = v; load(true); log.scrollIntoView({ behavior: matchMedia('(prefers-reduced-motion:reduce)').matches ? 'auto' : 'smooth' }); };
  const range = h('div', { class: 'seg', role: 'group', 'aria-label': 'Period' }, [7, 30, 90].map((n) => h('button', { type: 'button', 'aria-pressed': String(n === days), onclick: (e) => { days = n; range.querySelectorAll('button').forEach((b) => b.setAttribute('aria-pressed', String(b === e.target))); keepUrl(); count().catch(fail); } }, `${n} days`)));
  const count = async () => { const mine = days, d = await api('GET', `/orgs/${enc(org)}/activity?days=${days}`); if (mine === days) numbers.replaceChildren(...activityNumbers(org, d, projects, { kind: (k) => only(what, 'kind:' + k), actor: (a) => only(actor, a), project: (p) => only(proj, p) })); };
  const load = async (fresh) => {
    const mine = ++turn, s = ask(); if (fresh) { last = 0; keepUrl(); } if (last) s.set('before', last);
    let d; try { d = await api('GET', `/orgs/${enc(org)}/audit?limit=100&${s}`); } catch (e) { return fail(e); }
    if (mine !== turn) return; // a newer search is on its way
    const rows = table(['When', 'Who', 'What', 'Where'], eventRows(d.events)).querySelectorAll('tbody tr');
    if (fresh) body.replaceChildren(); body.append(...rows); if (d.events.length) last = d.events[d.events.length - 1].id;
    if (!body.children.length) body.append(h('tr', null, h('td', { colspan: 4 }, none('search', 'Nothing matches.'))));
    more.replaceChildren(d.more ? btn('Show older', () => load(false)) : '');
    const e = ask(); files.replaceChildren(...['csv', 'jsonl'].map((f) => { const x = new URLSearchParams(e); x.set('format', f); return h('a', { class: 'btn', href: `/api/orgs/${enc(org)}/audit?${x}`, download: '' }, icon('down'), f.toUpperCase()); }));
  };
  let wait; q.addEventListener('input', () => { clearTimeout(wait); wait = setTimeout(() => load(true), 250); });
  [actor, what, proj, from, to, noReads].forEach((e) => e.addEventListener('change', () => load(true)));
  const verify = btn('Check the seal', async () => { const r = await api('GET', `/orgs/${enc(org)}/audit/verify`); modal(r.ok ? 'The log is intact' : 'The log was changed', h('p', null, r.ok ? `${plural(r.checked, 'event')} checked. Nobody edited, removed or added one behind the scenes.${r.unsealed ? ` ${plural(r.unsealed, 'older event')} had no seal yet.` : ''}` : `Event ${r.first_bad} from ${exact(r.first_bad_at)} doesn’t match its seal. Somebody changed the database directly. Compare it with a backup.`)); }, '', 'shield');
  const filtered = state().size > 0;
  log.append(h('div', { class: 'filters' }, field('Search', q), field('Person', actor), field('What', what), field('Project', proj), field('From', from), field('Until', to)), h('div', { class: 'row bar' }, h('div', { class: 'grow' }, check('Only what changed something', noReads)), verify),
    h('div', { class: 'tablecard' }, h('table', { class: 'list stacks' }, h('thead', null, h('tr', null, ['When', 'Who', 'What', 'Where'].map((x) => h('th', null, x)))), body)), more);
  consolePage(org, 'activity', 'Activity', 'Who did what, and when. Values are never recorded.', range, numbers, log);
  await Promise.all([count(), load(true)]);
  if (filtered) log.scrollIntoView(); // a link from another page is about these events
}

// The kinds of work in the order in which they stand around the radar. Short names go left and right.
const WORK = [['reads', 'Reading', 'eye'], ['changes', 'Changing', 'edit'], ['connections', 'Connections', 'plug'], ['setup', 'Setup', 'gear'], ['approvals', 'Approvals', 'inbox'], ['signins', 'Signing in', 'user'], ['people', 'People', 'people'], ['tokens', 'Tokens', 'key']].map(([kind, label, ic]) => ({ kind, label, ic }));
function activityNumbers(org, d, projects, see) {
  const axes = WORK.map((k) => ({ ...k, ...d.kinds.find((x) => x.kind === k.kind) })), total = axes.reduce((n, a) => n + a.now, 0), was = axes.reduce((n, a) => n + a.before, 0), machine = d.daily.reduce((n, x) => n + x.machine, 0);
  if (!total) return [scene('pulse', 'Nothing happened in this period', 'Choose a longer one, or come back when your team has started.')];
  const change = (now, before) => (!d.compare ? '' : now === before ? 'same as before' : !before ? 'new' : `${now > before ? '+' : '−'}${num(Math.abs(Math.round(((now - before) / before) * 100)))}%`);
  const title = (p) => projects.find((x) => x.slug === p)?.name || p, personal = orgOf(org).personal;
  const top = (list, name, pick) => { const max = Math.max(1, ...list.map((x) => x.n)); return h('div', { class: 'ranks' }, list.map((x) => h('button', { type: 'button', title: 'Show in the log', onclick: () => pick(x.name) }, h('span', { class: 'grow wrapany' }, name(x.name)), meter([['s1', x.n]], max)))); };
  return [
    h('div', { class: 'figs' }, figure('activity', num(total), 'events', d.compare ? `${change(total, was)}${total === was ? '' : ` against the ${d.days} days before`}` : null, null, 'ink'), personal ? null : figure('people', num(d.active), d.active === 1 ? 'person was active' : 'people were active', null, adm(org, 'people')),
      figure('bot', Math.round((machine / total) * 100) + '%', 'done by machines', 'CI, servers and envx itself'), figure(d.failed ? 'warn' : 'shield', num(d.failed), 'failed sign-ins', d.failed ? 'Look at them if you see one you don’t expect' : 'None in this period')),
    h('section', { class: 'card shape-card' }, h('div', { class: 'shape-head' }, h('h3', null, 'What your organization did'), h('p', { class: 'muted small' }, 'Each ring is ten times the one inside it. Reading is only in the list, because apps read all the time. Choose a kind to see its events.'),
      h('div', { class: 'legend small' }, h('span', null, h('i', { class: 'key s1' }), `Last ${d.days} days`), d.compare ? h('span', null, h('i', { class: 'key was' }), `${d.days} days before`) : h('span', { class: 'muted' }, `The comparison starts once there are ${2 * d.days} days of history.`))),
      radarChart(axes.slice(1), d.compare, d.days, (a) => see.kind(a.kind)),
      h('div', { class: 'kinds' }, [...axes].sort((a, b) => b.now - a.now).map((a) => h('button', { type: 'button', title: 'Show in the log', onclick: () => see.kind(a.kind) }, h('span', { class: 'dot' }, icon(a.ic)), h('span', { class: 'grow' }, a.label), h('span', { class: 'muted small' }, change(a.now, a.before)), h('b', null, num(a.now)))))),
    h('div', { class: 'charts' }, columnChart(d.days > 31 ? 'Events per week' : 'Events per day', 'envx’s own work, such as updating a hosting provider, counts with the machines.', buckets(d.daily.map((x) => ({ ...x, changes: 0 }))), ['human', 'machine']), weekChart(d.times)),
    h('div', { class: 'charts' }, personal || !d.people.length ? null : h('section', { class: 'card' }, h('h3', null, 'Most active people'), h('p', { class: 'muted small' }, 'Everything except reading.'), top(d.people, (x) => x, see.actor)),
      d.projects.length ? h('section', { class: 'card' }, h('h3', null, 'Busiest projects'), h('p', { class: 'muted small' }, 'Changes, approvals and settings.'), top(d.projects, title, see.project)) : null),
  ];
}

// ---------- access reviews ----------
async function pageReviews(org) {
  const { reviews } = await api('GET', `/orgs/${enc(org)}/reviews`), open = reviews.find((r) => r.status === 'open');
  const days = pick([[30, '30 days'], [90, '3 months'], [365, '1 year']], 90), file = h('a', { class: 'btn', download: '', href: '' }, icon('down'), 'Download'), upd = () => { file.href = `/api/orgs/${enc(org)}/evidence?days=${days.value}`; };
  days.onchange = upd; upd();
  consolePage(org, 'reviews', 'Access reviews', 'Go through everybody’s access once a quarter and take away what is no longer needed.', open ? linkBtn(adm(org, 'reviews/' + open.id), 'Continue the open one', null, 'primary') : btn('Start a review', async () => { const r = await api('POST', `/orgs/${enc(org)}/reviews`, {}); go(adm(org, 'reviews/' + r.id)); }, 'primary'),
    table(['Review', 'State', 'Result', ''], reviews.map((r) => [h('b', null, r.name), r.status === 'open' ? `${r.decided} of ${r.total} decided` : h('div', null, 'finished', h('div', { class: 'muted small' }, r.done_by + ' · ', when(r.done_at))), r.status === 'open' ? '' : `${r.total - r.remove} kept, ${r.remove} removed`, linkBtn(adm(org, 'reviews/' + r.id), r.status === 'open' ? 'Continue' : 'Open', null, 'sm')]), ['review', 'No review yet. The first one takes a few minutes.']),
    section('Evidence for an audit', 'One ZIP with people, access, tokens, approvals, rules, reviews and the log as CSV files, with a checksum for each. No values in it. Useful for SOC 2, ISO 27001 or a customer’s questions.', null, h('div', { class: 'row foot' }, field('Period', days), file)));
}
async function pageReview(org, id) {
  const base = `/orgs/${enc(org)}/reviews/${id}`, d = await api('GET', base), r = d.review, open = r.status === 'open', again = stay(() => pageReview(org, id));
  const KIND = { member: 'People', invite: 'Open invites', token: 'Tokens', trust: 'CI without a token' }, left = d.items.filter((i) => !i.decision && !i.self), calm = left.filter((i) => !i.flags.length);
  const put = async (items, decision) => { await api('PATCH', base, { items: items.map((i) => i.id), decision }); const y = scrollY; await again(); window.scrollTo(0, y); };
  const REMARK = { ...ISSUES, admin: 'full access', no_2fa: 'no two-factor', idle: 'not active for 90 days', disabled: 'account disabled' };
  const access = (i) => { const a = i.access, line = (...x) => h('div', { class: 'small' }, ...x);
    if (i.kind === 'member') return [line(h('b', null, a.role), ' · last active ', when(a.last_active)), a.projects.length ? h('details', null, h('summary', null, plural(a.projects.length, 'project')), a.projects.map((p) => line(h('b', null, p.project), ` ${p.role}: `, p.envs.filter((e) => e.level !== 'none').map((e) => `${e.env} ${levelText[e.level] || e.level}`).join(', ') || 'nothing'))) : line('no project')];
    if (i.kind === 'invite') return [line(h('b', null, a.role), ' · sent ', when(a.sent_at))];
    return [line(h('b', null, a.project), ` · ${a.env === 'any' ? 'every environment' : a.env} · ${a.service === 'any' ? 'every service' : a.service}`), a.repo ? line(h('span', { class: 'mono' }, a.repo), ' ' + a.ref) : null, line(`${a.owner || 'nobody'} answers for it · used `, when(a.last_used))]; };
  const decide = (i) => { if (!open) return h('div', null, i.outcome || i.decision, h('div', { class: 'muted small' }, i.decided_by)); if (i.self) return h('span', { class: 'muted small' }, 'Somebody else has to decide about you');
    return h('div', { class: 'seg', role: 'group', 'aria-label': i.label }, [['keep', 'Keep'], ['remove', 'Remove']].map(([v, t]) => h('button', { type: 'button', class: v === 'remove' ? 'rm' : '', 'aria-pressed': String(i.decision === v), onclick: () => put([i], i.decision === v ? '' : v).catch(fail) }, t))); };
  consolePage(org, 'reviews', r.name, open ? `${r.decided} of ${r.total} decided. Nothing changes until you finish.` : `Finished by ${r.done_by} on ${day(r.done_at)}`, h('a', { class: 'btn', href: `/api${base}?format=csv`, download: '' }, icon('down'), 'CSV'),
    open && calm.length ? h('div', { class: 'row bar' }, btn(`Keep all ${calm.length} without a remark`, () => put(calm, 'keep'))) : null,
    Object.entries(KIND).map(([k, t]) => { const l = d.items.filter((i) => i.kind === k); return l.length ? section(t, null, null, table([k === 'member' ? 'Person' : 'What', 'Access', open ? 'Decision' : 'Result'], l.map((i) => [h('div', null, h('b', null, i.label), i.flags.length ? h('div', { class: 'warned small' }, icon('warn'), i.flags.map((f) => REMARK[f] || f).join(', ')) : null), h('div', null, access(i)), decide(i)]))) : null; }),
    open && !left.length && r.decided < r.total ? h('p', { class: 'live-note' }, icon('warn'), 'Almost done. Another admin has to decide about you, then either of you can finish.') : null,
    open ? h('div', { class: 'savebar' }, h('button', { type: 'button', class: 'danger', onclick: () => confirmBox('Cancel this review?', 'Your decisions are thrown away.', 'Cancel the review', async () => { await api('DELETE', base); go(adm(org, 'reviews')); }) }, 'Cancel review'),
      btn(r.remove ? `Finish and remove ${r.remove}` : 'Finish', async () => { const run = async () => { const x = await api('POST', base + '/finish'); toast(x.failed ? `Finished. ${x.failed} could not be removed, see the list.` : `Finished. ${x.removed} removed.`, !!x.failed); again(); }; if (r.remove) confirmBox('Finish the review?', `${plural(r.remove, 'person, invite or token', 'people, invites and tokens')} will lose access right away.`, 'Finish', run); else await run(); }, 'primary', null, { disabled: r.decided < r.total })) : null);
}

// ---------- integrations ----------
async function pageIntegrations(org) {
  const again = stay(() => pageIntegrations(org)), personal = orgOf(org).personal;
  const [x, hooks, ai] = await Promise.all([api('GET', `/orgs/${enc(org)}/integrations`), personal ? { hooks: [] } : api('GET', `/orgs/${enc(org)}/hooks`), personal ? null : api('GET', `/orgs/${enc(org)}/apps`)]), at = (p) => linkTo(`/o/${org}/p/${p}/settings`, p);
  const status = (s, t) => (!s ? 'not used yet' : s === 'ok' ? h('span', null, 'delivered ', when(t)) : h('span', { class: 'warned' }, icon('warn'), s));
  const add = (kind) => { const n = h('input', { placeholder: kind === 'audit' ? 'Splunk' : '#security', maxlength: 60 }), url = h('input', { type: 'password', autocomplete: 'off', placeholder: 'https://…' }), only = h('input', { type: 'checkbox' }), hd = h('input', { placeholder: 'Authorization', class: 'mono' }), v = h('input', { type: 'password', autocomplete: 'off' });
    modal(kind === 'audit' ? 'Send the log somewhere' : 'New alert', h('div', null, h('p', { class: 'muted small' }, kind === 'audit' ? 'Every event, in order, as JSON lines. Works with Splunk, Datadog, Elastic, Vector or your own endpoint. If the other side is down, envx waits and sends the rest later.' : 'One short message for each important event: people, tokens, rules, emergency access, deletions.'), field('Name', n), field('Address', url), kind === 'audit' ? check('Only changes, without every read', only) : null, h('details', null, h('summary', null, 'It needs a header'), field('Header', hd), field('Value', v))),
      (close) => [h('button', { type: 'button', onclick: close }, 'Cancel'), btn('Add', async () => { const r = await api('POST', `/orgs/${enc(org)}/hooks`, { kind, name: n.value, url: url.value, header: hd.value, value: v.value, changes_only: only.checked }); close(); again(); secretBox('Added', 'Your own endpoint can check the X-Envx-Signature header (HMAC-SHA256 of the body) with this secret. Slack and Discord don’t need it.', r.secret); }, 'primary')]); };
  const hookTable = (kind, none) => table(['Name', 'Goes to', 'Last result', ''], hooks.hooks.filter((k) => k.kind === kind).map((k) => [h('b', null, k.name || k.host), k.host, h('div', null, status(k.last_status, k.last_at), k.failing_since ? h('div', { class: 'warned small' }, 'failing since ', when(k.failing_since)) : null, k.waiting ? h('div', { class: 'muted small' }, plural(k.waiting, 'event') + ' waiting') : null, k.lost ? h('div', { class: 'warned small' }, plural(k.lost, 'message') + ' lost') : null), h('div', { class: 'row tight' }, btn('Test', async () => { const r = await api('POST', `/orgs/${enc(org)}/hooks/${k.id}/test`); toast(r.status === 'ok' ? 'Delivered' : r.status, r.status !== 'ok'); again(); }, 'sm'), h('button', { type: 'button', class: 'sm danger', onclick: () => confirmBox('Remove ' + (k.name || k.host) + '?', 'It gets no more messages.', 'Remove', async () => { await api('DELETE', `/orgs/${enc(org)}/hooks/${k.id}`); again(); }) }, 'Remove'))]), none);
  consolePage(org, 'integrations', 'Integrations', null, null,
    personal ? null : [section('Alerts', 'Slack, Discord or any HTTPS address hears about important events.', h('button', { type: 'button', onclick: () => add('alerts') }, icon('plus'), 'Add'), hookTable('alerts', ['warn', 'No alerts yet.'])), section('Log stream', 'The whole activity log, live, in your own log system.', h('button', { type: 'button', onclick: () => add('audit') }, icon('plus'), 'Add'), hookTable('audit', ['activity', 'The log stays in envx only.']))],
    section('Hosting providers', 'Vercel, Netlify, Render, Railway, Fly.io, Heroku, Cloudflare, AWS and Google Cloud. Set up in the settings of each project.', null, table(['Project', 'From', 'To', 'Token from', 'State'], x.hosting.flatMap((c) => c.targets.map((t) => [at(c.project), `${t.env} · ${t.service || 'shared'}`, h('div', null, c.name, h('div', { class: 'muted small wrapany' }, placeText(t))), h('div', null, c.token_by, c.token_by_left ? h('div', { class: 'warned small' }, icon('warn'), 'not here any more') : null), t.state === 'error' ? h('span', { class: 'warned' }, icon('warn'), 'failed') : [HSTATE[t.state] || 'not sent yet', t.last_sync_at ? [' · ', when(t.last_sync_at)] : '']])), ['up', 'Nothing is sent anywhere.'])),
    ai ? section('Claude and other AI apps', { '': 'Each person decides what their app can see. ', names: 'Apps see names here, never values. ', off: 'Not allowed in this organization. ' }[ai.rule] || '', linkBtn(adm(org, 'rules'), 'Change the rule'), table(['Person', 'App', 'Can', 'Last used'], ai.apps.map((a) => [a.user, h('div', null, a.name, h('div', { class: 'muted small' }, a.host || 'on their computer')), appScopes(a), when(a.last_used || a.created_at)]), ['bot', 'Nobody has connected one.'])) : null,
    section('GitHub Actions secrets', 'Set up in the settings of each project.', null, table(['Project', 'Repository', 'Token from', 'State'], x.github.map((g) => [at(g.project), h('span', { class: 'mono' }, g.repo), h('div', null, g.token_by || '—', g.token_at ? h('div', { class: 'muted small' }, when(g.token_at)) : null), g.failing ? h('span', { class: 'warned' }, icon('warn'), `${g.failing} of ${g.targets} failing`) : g.targets ? ['up to date', g.last_sync_at ? [' · ', when(g.last_sync_at)] : ''] : 'nothing copied']), ['git', 'No project is connected.'])),
    section('Webhooks of projects', 'Tell a channel when the variables of one project change.', null, table(['Project', 'Goes to', 'Added by', 'Last result'], x.webhooks.map((w) => [at(w.project), w.name || w.host, w.created_by || '—', status(w.last_status, w.last_at)]), ['link', 'None yet.'])));
}

// ---------- trash, settings ----------
async function pageTrash(org) {
  const { items } = await api('GET', `/orgs/${enc(org)}/trash`);
  consolePage(org, 'trash', 'Trash', 'Deleted projects, environments and services stay here for 30 days.', null, !items.length ? scene('bin', 'The trash is empty', 'When somebody deletes a project, an environment or a service, you can bring it back from here.') : trashTable(org, items, () => pageTrash(org)));
}
async function pageOrgSettings(org) {
  const o = orgOf(org), n = h('input', { value: o.name, maxlength: 80 });
  consolePage(org, 'settings', 'Settings', null, null,
    section('Name', null, null, h('div', { class: 'narrowform' }, field('Name', n, `The short name “${org}” stays. It is part of every link and every repo’s .envx.json.`), btn('Save', async () => { await api('PATCH', `/orgs/${enc(org)}`, { name: n.value }); await loadMe(); toast('Saved'); pageOrgSettings(org); }))),
    o.role === 'owner' ? section('Delete this organization', 'Move its projects to the trash first. After this, everything in it is gone for good, the trash included.', null, h('button', { type: 'button', class: 'danger', onclick: () => confirmBox('Delete ' + o.name + '?', 'This can’t be undone.', 'Delete for good', async () => { await api('DELETE', `/orgs/${enc(org)}`, { confirm: org }); await loadMe(); go('/'); }, org) }, 'Delete ' + o.name)) : null);
}
