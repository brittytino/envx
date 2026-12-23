'use strict';
/* What everybody in an organization sees: its projects, the inbox, the people. */

// ---------- home: what needs you, the shortcuts, and all projects ----------
const COVERS = ['dev', 'main', 'art', 'stage'];
async function pageOrg(org) {
  const me = orgOf(org), team = !me.personal, admin = isOrgAdmin(org);
  if (!me.slug) return mount(layout(null, h('div', { class: 'blank' }, h('h1', null, 'Not found'), h('p', null, 'You are not in this organization, or it was deleted.'))));
  const [{ projects }, info, guide, inbox] = await Promise.all([api('GET', `/orgs/${enc(org)}/projects`), api('GET', `/orgs/${enc(org)}`), S.me.server_admin ? api('GET', '/admin/guide').catch(() => null) : null, team ? api('GET', `/orgs/${enc(org)}/inbox`).catch(() => null) : null]);
  if (inbox) S.inbox = { org, n: inbox.todo, at: Date.now() };
  const can = info.can_create_projects, hour = new Date().getHours(), first = (S.me.user.name || '').trim().split(/\s+/)[0];
  const hello = (hour < 5 ? 'Good evening' : hour < 12 ? 'Good morning' : hour < 18 ? 'Good afternoon' : 'Good evening') + (first ? ', ' + first : '');
  const vars = projects.reduce((n, p) => n + p.variables, 0);
  const quick = (ic, label, to, cls) => (typeof to === 'string' ? h('a', { href: '#' + to, class: cls || null }, h('span', { class: 'dot' }, icon(ic)), label) : h('button', { type: 'button', onclick: to }, h('span', { class: 'dot' }, icon(ic)), label));

  // One thing to do next, the most urgent one.
  const next = inbox && inbox.todo ? [`${inbox.todo === 1 ? 'One request waits' : inbox.todo + ' requests wait'} for your answer`, linkBtn(`/o/${org}/inbox`, 'Open the inbox')]
    : guide && guide.left && !guide.hidden ? [GUIDE[guide.steps.find((x) => !x.done && !x.optional)?.id]?.[0] || 'Finish setting up this server', linkBtn('/server/guide', 'Continue setting up')]
    : !S.me.two_factor && !S.cfg.sso ? ['Protect your account with a second step', linkBtn('/account', 'Turn on two-factor')]
    : team && admin && info.members.length < 2 ? ['Bring your team in', linkBtn(`/o/${org}/admin/people`, 'Invite people')]
    : ['Start any app with its variables', btn('Copy the command', () => copy('envx run -- npm run dev'), '', 'copy')];
  const health = team && admin ? h('a', { class: 'card health', href: `#/o/${org}/admin` }, h('p', { class: 'muted' }, 'Checking your organization…')) : null, week = h('div');

  const list = h('div', { class: 'projects' });
  const find = projects.length > 6 ? h('input', { type: 'search', id: 'find', placeholder: 'Find a project', 'aria-label': 'Find a project', oninput: () => draw() }) : null;
  const tile = (p) => h('a', { class: 'project', href: `#/o/${org}/p/${p.slug}` },
    h('div', { class: 'cover', 'aria-hidden': 'true' }, h('img', { src: COVERS[projects.indexOf(p) % 4] + '.webp', alt: '', loading: 'lazy' }), avatar(p.name, 'square'), h('span', { class: 'dot go' }, icon('arrow'))),
    h('h3', null, p.name, p.restricted ? [' ', h('span', { title: 'Only people who were added can open it' }, icon('lock'))] : null), h('div', { class: 'muted small repo' }, (p.repo_url || '').replace(/^https?:\/\//, '') || 'no repository'),
    h('div', { class: 'row' }, h('span', { class: 'pill' }, icon('code'), plural(p.variables, 'variable')), p.services ? h('span', { class: 'pill' }, icon('layers'), plural(p.services, 'service')) : null));
  const draw = () => {
    const f = (find?.value || '').trim().toLowerCase(), shown = projects.filter((p) => !f || (p.name + ' ' + p.repo_url).toLowerCase().includes(f));
    list.replaceChildren(...shown.map(tile), ...(can && !f ? [h('button', { type: 'button', class: 'project new', onclick: () => newProjectModal(org) }, h('span', { class: 'dot' }, icon('plus')), 'New project')] : []));
    if (!shown.length && f) list.replaceChildren(h('p', { class: 'muted none' }, `Nothing matches “${f}”.`));
  };
  draw();
  mount(layout(org, h('div', { class: 'home' },
    h('div', null,
      h('div', { class: 'head', style: 'margin:0' }, h('div', { class: 'grow' }, h('h1', null, hello), h('p', { class: 'muted' }, `${me.name} has ${plural(projects.length, 'project')} and ${plural(vars, 'variable')}.`))),
      health,
      h('div', { class: 'quick' }, can ? quick('plus', 'New project', () => newProjectModal(org)) : null, team && admin ? quick('people', 'Invite', async () => inviteModal(org, info, stay(() => pageOrg(org)))) : null,
        team ? quick('inbox', 'Inbox', `/o/${org}/inbox`, 'inbox-link') : null, quick('terminal', 'Terminal', '/cli'), admin ? quick('plug', 'Connect', `/o/${org}/admin/integrations`) : null, team && admin ? null : quick('search', 'Search', openSearch))),
    h('div', { class: 'callout' }, h('p', null, next[0]), next[1], h('img', { src: 'art.webp', alt: '' }))),
  projects.length ? [h('div', { class: 'title-row' }, h('h2', null, 'Projects'), find), list]
    : can ? h('div', { class: 'blank dev' }, h('h2', null, 'Add your first project'), h('p', null, 'A project is usually one git repo. Create it here, or let your terminal find the .env files you already have.'), btn('New project', () => newProjectModal(org), 'primary', 'plus'),
        h('details', null, h('summary', null, 'From the terminal'), h('pre', null, 'envx login\ncd your-repo\nenvx init --create --scan')))
      : h('div', { class: 'blank' }, h('h2', null, 'Nothing here for you yet'), h('p', null, 'An admin has to add you to a project first.')), week));

  if (!health) return;
  let d; try { d = await api('GET', `/orgs/${enc(org)}/insights?days=7`); } catch { return void health.remove(); }
  const ok = d.checks.filter((c) => c.ok).length, all = d.checks.length, worst = d.checks.filter((c) => !c.ok).sort((a, b) => 'hml'.indexOf(a.level[0]) - 'hml'.indexOf(b.level[0]))[0], t = d.totals;
  health.replaceChildren(ring(ok, all, true), h('div', { class: 'grow' }, h('b', null, ok === all ? 'Everything looks good' : `${ok} of ${all} checks passed`), h('span', { class: 'muted' }, worst ? 'Next: ' + worst.title : 'Nothing needs you right now.')), icon('arrow'));
  if (t.reads || t.changes) week.replaceChildren(h('div', { class: 'title-row' }, h('h2', null, 'The last 7 days'), linkBtn(`/o/${org}/admin`, 'See more', null, 'sm')), h('div', { class: 'figs' },
    figure('eye', num(t.reads), 'times variables were read', spark(d.daily, (x) => x.human + x.machine)), figure('edit', num(t.changes), 'changes', spark(d.daily, (x) => x.changes)), figure('people', `${num(t.active_people)} of ${num(t.people)}`, 'people were active', null, `/o/${org}/admin/people`)));
}
// One number with its picture. `more` goes below it.
const figure = (ic, n, label, more, path, cls) => h(path ? 'a' : 'div', { class: 'fig' + (cls ? ' ' + cls : ''), href: path && '#' + path }, h('span', { class: 'dot' }, icon(ic)), h('b', null, n), h('span', null, label), more ? (more instanceof Node ? more : h('small', null, more)) : null);
// A person in a list: a round picture with their letters, the name and one line below it.
const person = (name, sub, ...more) => h('div', { class: 'who' }, avatar(typeof name === 'string' ? name : name.textContent, 'soft'), h('div', null, typeof name === 'string' ? h('b', null, name) : name, ...more, sub ? h('div', { class: 'muted small wrapany' }, sub) : null));

function newProjectModal(org) {
  const name = h('input', { placeholder: 'shop', maxlength: 60 });
  const repo = h('input', { placeholder: 'https://github.com/acme/shop' });
  const svcs = h('textarea', { placeholder: 'api: apps/api\nweb: apps/web\nworker: services/worker', style: 'min-height:90px' });
  modal('New project', h('div', null, field('Project name', name), field('Repository URL (optional)', repo),
    field('Services, if one repo holds several (optional)', svcs, 'One “name: folder” per line. Private repos are fine: envx never reads your code.')),
  (close) => [h('button', { type: 'button', onclick: close }, 'Cancel'), btn('Create project', async () => {
    const services = svcs.value.split('\n').map((l) => l.trim()).filter(Boolean).map((l) => { const [n, p] = l.split(':'); return { name: n.trim(), path: (p || n).trim() }; });
    const p = await api('POST', `/orgs/${enc(org)}/projects`, { name: name.value, repo_url: repo.value, services }); close(); go(`/o/${org}/p/${p.slug}`);
  }, 'primary')]);
}

// ---------- the inbox: everything that waits for you, across all projects ----------
async function pageInbox(org) {
  const again = stay(() => pageInbox(org));
  const d = await api('GET', `/orgs/${enc(org)}/inbox`);
  S.inbox = { org, n: d.todo, at: Date.now() };
  const mine = [...d.changes.filter((c) => c.mine).map((c) => ({ c })), ...d.access.filter((g) => g.mine).map((g) => ({ g }))];
  const forYou = [...d.changes.filter((c) => !c.mine).map((c) => ({ c })), ...d.access.filter((g) => !g.mine).map((g) => ({ g }))].sort((a, b) => (a.c || a.g).created_at - (b.c || b.g).created_at);
  const line = ({ c, g }) => c
    ? h('div', { class: 'item' }, h('div', { class: 'who' }, avatar(c.created_by, 'soft'), h('div', null, h('b', null, `${c.project} · ${c.env}`, c.service && c.service !== 'shared' ? ' · ' + c.service : ''), h('div', { class: 'mono small' }, c.summary), c.note ? h('p', { class: 'said' }, c.note) : null,
        h('div', { class: 'muted small' }, c.mine ? 'Your change' : c.created_by, ' · ', when(c.created_at)))),
      h('div', { class: 'row' }, btn(c.can_review ? 'Review' : 'View', () => reviewChange(org, c.project, c, again), c.can_review ? 'primary' : '')))
    : h('div', { class: 'item' }, h('div', { class: 'who' }, avatar(g.user, 'soft'), h('div', null, h('b', null, `${g.project} · ${g.env}`), h('div', null, `${g.mine ? 'You ask' : g.user + ' asks'} to ${g.level === 'write' ? 'read and change' : 'read'} it for ${plural(g.hours, 'hour')}`), h('p', { class: 'said' }, g.reason), h('div', { class: 'muted small' }, when(g.created_at)))),
      h('div', { class: 'row' }, grantButtons(org, g, again)));
  mount(layout(org, pageHead('inbox', 'Inbox', forYou.length ? `${plural(forYou.length, 'request')} waiting for your answer` : 'Requests from your team land here.'),
    forYou.length ? h('div', { class: 'items' }, forYou.map(line)) : h('div', { class: 'blank stage' }, h('h2', null, 'Nothing waits for you'), h('p', null, 'Changes that need a second person, and requests for access, show up here.')),
    mine.length ? section('Waiting for somebody else', null, null, h('div', { class: 'items' }, mine.map(line))) : null));
}
function grantButtons(org, g, done) {
  const act = (verb, text) => async () => { await api('POST', `/orgs/${enc(org)}/grants/${g.id}/${verb}`, {}); toast(text); countInbox(org, true); done(); };
  if (g.status === 'active') return g.can_decide || g.mine || isOrgAdmin(org) ? [btn('End now', act('revoke', 'Access ended'), 'danger')] : [];
  if (g.status !== 'pending') return [];
  return [g.can_decide || g.mine ? btn(g.mine ? 'Withdraw' : 'Decline', act('deny', g.mine ? 'Withdrawn' : 'Declined'), 'danger') : null, g.can_decide ? btn('Allow', act('approve', `${g.user} can open ${g.env} now`), 'primary') : null];
}

// ---------- people, for those who don't manage them ----------
async function pagePeople(org) {
  const d = await api('GET', `/orgs/${enc(org)}`);
  mount(layout(org, pageHead('people', 'People', `${plural(d.members.length, 'person', 'people')} in ${d.org.name}`),
    table(['Person', 'Role'], d.members.map((m) => [person(m.name || m.email, m.email), h('span', { title: ROLE_HELP[m.role] }, m.role)])),
    d.org.personal ? null : h('p', { style: 'margin-top:2rem' }, btn('Leave ' + d.org.name, () => leaveOrg(org, d.org.name), 'danger'))));
}
function leaveOrg(org, name) {
  confirmBox('Leave ' + name + '?', 'You lose access to its projects right away. Only an admin can let you back in.', 'Leave', async () => {
    await api('DELETE', `/orgs/${enc(org)}/members/${S.me.user.id}`); await loadMe(); go('/');
  });
}
