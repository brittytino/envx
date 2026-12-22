'use strict';
/* What everybody in an organization sees: its projects, the inbox, the people. */

// ---------- projects ----------
async function pageOrg(org) {
  const me = orgOf(org);
  if (!me.slug) return mount(layout(null, h('div', { class: 'blank' }, h('h1', null, 'Not found'), h('p', null, 'You are not in this organization, or it was deleted.'))));
  const [{ projects }, info, guide] = await Promise.all([api('GET', `/orgs/${enc(org)}/projects`), api('GET', `/orgs/${enc(org)}`), S.me.server_admin ? api('GET', '/admin/guide').catch(() => null) : null]);
  const can = info.can_create_projects;
  const head = h('div', { class: 'row head' }, h('h1', { class: 'grow' }, me.name, me.personal ? [' ', pill('personal', 'gray')] : null),
    can ? btn('New project', () => newProjectModal(org), 'primary', 'plus') : null);
  const list = h('div', { class: 'ledger' });
  const find = projects.length > 8 ? h('input', { type: 'search', id: 'find', placeholder: 'Find a project', 'aria-label': 'Find a project', oninput: () => draw() }) : null;
  const draw = () => {
    const f = (find?.value || '').trim().toLowerCase(), shown = projects.filter((p) => !f || (p.name + ' ' + p.repo_url).toLowerCase().includes(f));
    list.replaceChildren(...shown.map((p) => h('a', { href: `#/o/${org}/p/${p.slug}` },
      h('h2', null, p.name, p.restricted ? [' ', h('span', { title: 'Only people who were added can open it' }, icon('lock'))] : null), h('span', { class: 'muted small repo' }, (p.repo_url || '').replace(/^https?:\/\//, '')),
      h('span', { class: 'small' }, plural(p.variables, 'variable'), p.services ? ' · ' + plural(p.services, 'service') : ''), icon('arrow'))));
    if (!shown.length) list.replaceChildren(h('p', { class: 'muted none' }, `Nothing matches “${f}”.`));
  };
  draw();
  const body = projects.length ? [find ? h('div', { class: 'bar' }, find) : null, list].filter(Boolean)
    : can ? [h('div', { class: 'blank' }, h('h2', null, 'No projects yet'),
        h('p', null, 'A project is usually one git repo. Create one here, or let your terminal find the .env files you already have:'),
        h('pre', null, 'envx login\ncd your-repo\nenvx init --create --scan   # imports every .env it finds'))]
      : [h('div', { class: 'blank' }, h('h2', null, 'Nothing here for you yet'), h('p', null, 'An admin has to add you to a project first.'))];
  mount(layout(org, head, orgHead(org, ''), ...(guide && guide.left && !guide.hidden ? [guideNote(guide)] : []), ...body));
}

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
    ? h('div', { class: 'item' }, h('div', null, h('b', null, `${c.project} · ${c.env}`, c.service && c.service !== 'shared' ? ' · ' + c.service : ''), h('div', { class: 'mono small' }, c.summary), c.note ? h('p', { class: 'said' }, c.note) : null,
        h('div', { class: 'muted small' }, c.mine ? 'Your change' : c.created_by, ' · ', when(c.created_at))),
      h('div', { class: 'row' }, btn(c.can_review ? 'Review' : 'View', () => reviewChange(org, c.project, c, again), c.can_review ? 'primary' : '')))
    : h('div', { class: 'item' }, h('div', null, h('b', null, `${g.project} · ${g.env}`), h('div', null, `${g.mine ? 'You ask' : g.user + ' asks'} to ${g.level === 'write' ? 'read and change' : 'read'} it for ${plural(g.hours, 'hour')}`), h('p', { class: 'said' }, g.reason), h('div', { class: 'muted small' }, when(g.created_at))),
      h('div', { class: 'row' }, grantButtons(org, g, again)));
  mount(layout(org, h('h1', null, 'Inbox'), orgHead(org, 'inbox'),
    forYou.length ? h('div', { class: 'items' }, forYou.map(line)) : h('div', { class: 'blank' }, h('h2', null, 'Nothing waits for you'), h('p', null, 'Changes that need a second person, and requests for access, show up here.')),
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
  mount(layout(org, h('h1', null, 'People'), orgHead(org, 'people'),
    table(['Person', 'Role'], d.members.map((m) => [h('div', null, h('b', null, m.name), h('div', { class: 'muted small' }, m.email)), h('span', { title: ROLE_HELP[m.role] }, m.role)])),
    d.org.personal ? null : h('p', { style: 'margin-top:2rem' }, btn('Leave ' + d.org.name, () => leaveOrg(org, d.org.name), 'danger'))));
}
function leaveOrg(org, name) {
  confirmBox('Leave ' + name + '?', 'You lose access to its projects right away. Only an admin can let you back in.', 'Leave', async () => {
    await api('DELETE', `/orgs/${enc(org)}/members/${S.me.user.id}`); await loadMe(); go('/');
  });
}
