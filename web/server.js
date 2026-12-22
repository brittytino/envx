'use strict';
/* Running the server. Server admins manage accounts and settings; they never get to see anybody's variables here. */

const SERVER = [['', [['', 'Status'], ['accounts', 'Accounts'], ['orgs', 'Organizations'], ['sso', 'Single sign-on'], ['log', 'Server log']]]];
const serverPage = (active, title, sub, actions, ...body) => mount(layout(null, h('div', { class: 'console own' }, ...sideNav(SERVER, '/server', active, 'Server'), h('div', { class: 'pane' }, h('div', { class: 'row head' }, h('div', { class: 'grow' }, h('h1', null, title), sub ? h('p', { class: 'muted' }, sub) : null), actions || null), ...body))));
const size = (n) => (n >= 1e9 ? (n / 1e9).toFixed(1) + ' GB' : n >= 1e6 ? (n / 1e6).toFixed(1) + ' MB' : Math.max(1, Math.round(n / 1000)) + ' kB');

async function pageServer(tab) {
  if (!S.me.server_admin) return go('/');
  return ({ '': serverStatus, accounts: serverAccounts, orgs: serverOrgs, sso: serverSSO, log: serverLog }[tab] || (() => go('/server')))();
}

async function serverStatus() {
  const d = await api('GET', '/admin/status'), fact = (k, ...v) => h('div', null, h('dt', null, k), h('dd', null, ...v)), b = d.backup || {};
  const set = (k) => async (e) => { try { await api('PUT', '/admin/settings', { [k]: e.target.value }); S.cfg = null; S.cfg = await api('GET', '/config'); toast('Saved'); } catch (x) { fail(x); serverStatus(); } };
  const up = d.uptime < 3600 ? Math.round(d.uptime / 60) + ' min' : d.uptime < 172800 ? Math.round(d.uptime / 3600) + ' hours' : Math.round(d.uptime / 86400) + ' days';
  serverPage('', 'Server', `envx ${d.version}, running for ${up}`, null,
    d.warnings.length ? h('div', null, d.warnings.map((w) => h('p', { class: 'live-note' + (w.level === 'bad' ? ' bad' : '') }, icon('warn'), w.text))) : h('p', null, h('span', { class: 'yes' }, icon('check')), ' Nothing needs you.'),
    h('div', { class: 'figs' }, [[num(d.users), 'Accounts'], [num(d.orgs), 'Organizations'], [num(d.projects), 'Projects'], [num(d.variables), 'Variables']].map(([n, l]) => h('div', { class: 'fig' }, h('span', null, l), h('b', null, n)))),
    section('Who can come in', null, null, h('div', { class: 'rule' }, h('div', null, h('label', { for: 'r-signup' }, 'New accounts'), h('p', { class: 'muted small' }, 'On the internet, keep this on invitation only.')), h('div', { class: 'ctl' }, pick([['invite', 'By invitation only'], ['open', 'Anybody can sign up']], d.signup, { id: 'r-signup', onchange: set('signup') }))),
      h('div', { class: 'rule' }, h('div', null, h('label', { for: 'r-orgs' }, 'New organizations'), h('p', { class: 'muted small' }, 'A company usually needs only one.')), h('div', { class: 'ctl' }, pick([['anyone', 'Everybody can create one'], ['admin', 'Only server admins']], d.org_create, { id: 'r-orgs', onchange: set('org_create') })))),
    section('Backup', b.hours ? `Every ${plural(b.hours, 'hour')}, the last ${b.keep} are kept in ${b.dir}.` : 'Automatic backups are off. Set ENVX_BACKUP_DIR to turn them on.', b.dir ? btn('Back up now', async () => { const r = await api('POST', '/admin/backup'); if (!r.ok) throw new Error(r.error || 'The backup failed'); toast(`Saved ${size(r.bytes)}`); serverStatus(); }) : null,
      h('dl', { class: 'facts' }, fact('Last one', b.last_at ? when(b.last_at) : 'never', b.last_error ? h('span', { class: 'warned small' }, icon('warn'), b.last_error) : null), fact('Files', num(b.files)), fact('Database', size(d.db_bytes)), fact('Free space', d.disk_free ? size(d.disk_free) : 'unknown')), h('p', { class: 'muted small' }, 'A backup is useless without the master key. Keep a copy of the key somewhere else.')),
    section('Set up', null, null, h('dl', { class: 'facts' }, fact('Address', d.public_url || 'not set'), fact('E-mail', d.email ? 'on' : 'off'), fact('GitHub sign-in', d.github ? 'on' : 'off'), fact('Single sign-on', d.sso ? 'on' : 'off'), fact('Master key', d.key.source === 'file' ? 'in a file next to the data' : 'from the environment', h('span', { class: 'muted small block' }, (d.key.id || '') + (d.key.rotated_at ? ', replaced ' + day(d.key.rotated_at) : ''))))));
}

async function serverAccounts() {
  const list = h('div'), find = h('input', { type: 'search', id: 'find', placeholder: 'Find an account', 'aria-label': 'Find an account' }); let wait;
  const draw = async () => {
    const { users } = await api('GET', '/admin/users?q=' + enc(find.value.trim()));
    list.replaceChildren(table(['Account', 'Signs in with', 'Organizations', 'Last active', ''], users.map((u) => [h('div', null, h('b', null, u.name || u.email), u.server_admin ? [' ', pill('server admin')] : null, u.disabled ? [' ', pill('disabled', 'gray')] : null, h('div', { class: 'muted small' }, u.email)), h('div', null, [u.password ? 'password' : null, ...u.identities].filter(Boolean).join(', ') || '—', u.two_factor ? h('div', { class: 'muted small' }, 'with two-factor') : null), u.orgs.filter((o) => !o.personal).map((o) => o.name).join(', ') || '—', when(u.last_active), h('button', { type: 'button', class: 'sm', onclick: () => manage(u) }, 'Manage')]), 'Nobody matches.'));
  };
  // the server says no when something would be left without an owner, or when projects go along
  const drop = async (p, u) => { try { await api('DELETE', p); } catch (e) { if (e.why !== 'projects') throw e; setTimeout(() => confirmBox('Delete their projects too?', e.message, 'Delete everything', async () => { await api('DELETE', p + '?force=1'); toast('Account deleted'); draw(); }, u.email)); return; } toast('Account deleted'); };
  const manage = (u) => {
    const self = u.id === S.me.user.id, act = (label, sub, fn, cls) => h('div', { class: 'rule' }, h('div', null, h('b', null, label), h('p', { class: 'muted small' }, sub)), h('div', { class: 'ctl' }, btn(label, async () => { await fn(); close(); draw(); }, cls || '')));
    const p = `/admin/users/${u.id}`, close = modal(u.name || u.email, h('div', null, h('p', { class: 'muted' }, u.email),
      u.two_factor ? act('Reset two-factor', 'For somebody who lost their phone. Make sure it is really them, for example by phone.', async () => { await api('POST', p + '/reset-2fa'); toast('Two-factor is off for them'); }) : null,
      act('Reset password', 'They get a link to choose a new one.', async () => { const r = await api('POST', p + '/reset-password'); if (r.link) setTimeout(() => secretBox('Send them this link', 'It works for 24 hours. Anybody who has it can sign in as them.', r.link)); else toast('Sent to ' + u.email); }),
      self ? null : act(u.server_admin ? 'Take away server admin' : 'Make server admin', 'Server admins manage accounts, settings and backups.', async () => { await api('PATCH', p, { server_admin: !u.server_admin }); }),
      self ? null : act(u.disabled ? 'Enable account' : 'Disable account', u.disabled ? 'They can sign in again.' : 'Signs them out everywhere. Nothing is deleted.', async () => { const r = await api('PATCH', p, { disabled: !u.disabled }); if (r.kept_tokens) toast(`${plural(r.kept_tokens, 'access token')} they made for servers still work`); }),
      self ? null : h('div', { class: 'rule' }, h('div', null, h('b', null, 'Delete account'), h('p', { class: 'muted small' }, 'Their personal workspace goes with it.')), h('div', { class: 'ctl' }, h('button', { type: 'button', class: 'danger', onclick: () => { close(); confirmBox('Delete ' + u.email + '?', 'Their personal workspace and everything in it is gone for good.', 'Delete account', async () => { await drop(p, u); draw(); }, u.email); } }, 'Delete…')))), (c) => [h('button', { type: 'button', onclick: c }, 'Close')], true);
  };
  find.addEventListener('input', () => { clearTimeout(wait); wait = setTimeout(() => draw().catch(fail), 250); });
  serverPage('accounts', 'Accounts', 'Everybody who can sign in to this server.', null, h('div', { class: 'bar' }, find), list); await draw();
}
async function serverOrgs() {
  const { orgs } = await api('GET', '/admin/orgs'), team = orgs.filter((o) => !o.personal);
  serverPage('orgs', 'Organizations', `${plural(team.length, 'organization')}, and ${plural(orgs.length - team.length, 'personal workspace')}. You see their size, never their variables.`, null, table(['Organization', 'Owners', 'People', 'Projects', 'Variables', 'Last active'], team.map((o) => [h('div', null, h('b', null, o.name), h('div', { class: 'muted small' }, o.slug)), o.owners.join(', ') || '—', num(o.members), num(o.projects), num(o.variables), when(o.last_active)]), 'No organization yet.'));
}
async function serverSSO() {
  const d = await api('GET', '/admin/sso'), env = d.source === 'environment', t = (k, ph) => h('input', { value: d[k] || '', placeholder: ph, disabled: env });
  const iss = t('issuer', 'https://acme.okta.com'), cid = t('client_id', ''), sec = h('input', { type: 'password', autocomplete: 'off', disabled: env, placeholder: d.has_secret ? 'empty keeps the current one' : '' }), name = t('name', 'Okta'), dom = h('input', { value: (d.domains || []).join(', '), placeholder: 'acme.com', disabled: env }), claim = t('groups_claim', 'groups');
  const linkOld = h('input', { type: 'checkbox', checked: d.link_existing, disabled: env }), org = pick([['', 'None. An admin invites them'], ...S.me.orgs.filter((o) => !o.personal).map((o) => [o.slug, o.name])], d.org, { disabled: env }), role = pick(['guest', 'viewer', 'member', 'admin'], d.role || 'member', { disabled: env });
  serverPage('sso', 'Single sign-on', 'Let people sign in with the company account they already have: Okta, Entra ID, Google Workspace, Keycloak, Auth0 or anything that speaks OpenID Connect.', d.enabled && !env ? btn('Turn off', () => confirmBox('Turn off single sign-on?', 'People who only use it can’t sign in until they have a password.', 'Turn off', async () => { await api('DELETE', '/admin/sso'); S.cfg = await api('GET', '/config'); serverSSO(); }), 'danger') : null,
    env ? h('p', { class: 'live-note' }, 'These settings come from the server’s environment variables. Change them there.') : null,
    h('ol', { class: 'steps' }, h('li', null, h('span', { class: 'n' }, '1'), h('div', null, h('h3', null, 'Create an app at your provider'), h('p', { class: 'muted' }, 'Choose “Web application” with OpenID Connect, and give it this redirect address:'), command(d.callback_url))),
      h('li', null, h('span', { class: 'n' }, '2'), h('div', { class: 'narrowform' }, h('h3', null, 'Copy its details here'), field('Issuer address', iss), env ? null : btn('Test the address', async () => { const r = await api('POST', '/admin/sso/test', { issuer: iss.value }); if (r.ok) toast('Found it'); else throw new Error(r.error || 'No answer'); }, 'sm'), field('Client ID', cid), field('Client secret', sec), field('Name on the button', name))),
      h('li', null, h('span', { class: 'n' }, '3'), h('div', { class: 'narrowform' }, h('h3', null, 'Decide who gets in'), field('E-mail domains', dom, 'Only people with these addresses can sign in this way.'), field('New people join', org), field('With the role', role), field('Claim with their groups (optional)', claim, 'Connect groups by their name in the console, under Groups.'), check('Connect to an account that already has the same address', linkOld), env ? null : btn(d.enabled ? 'Save' : 'Turn on', async () => {
        await api('PUT', '/admin/sso', { enabled: true, issuer: iss.value.trim(), client_id: cid.value.trim(), client_secret: sec.value, name: name.value, domains: dom.value.split(/[\s,]+/).filter(Boolean), link_existing: linkOld.checked, org: org.value, role: role.value, groups_claim: claim.value.trim() }); S.cfg = await api('GET', '/config'); toast('Single sign-on is on'); serverSSO();
      }, 'primary')))));
}
async function serverLog() {
  const box = h('div'), more = h('div', { style: 'margin-top:1rem' }); let all = [];
  const load = async () => { const d = await api('GET', '/admin/audit?limit=100' + (all.length ? '&before=' + all[all.length - 1].id : '')); all = all.concat(d.events); box.replaceChildren(table(['When', 'Who', 'What', 'Where'], eventRows(all), 'Nothing yet.')); more.replaceChildren(d.more ? btn('Show older', load) : ''); };
  serverPage('log', 'Server log', 'Sign-ins, accounts and settings. What happens inside an organization is in its own activity log.', null, box, more); await load();
}
