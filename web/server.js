'use strict';
/* Running the server. Server admins manage accounts and settings; they never get to see anybody's variables here. */

const SERVER = [['', 'Status', 'server'], ['guide', 'Getting started', 'compass'], ['accounts', 'Accounts', 'people'], ['orgs', 'Organizations', 'layers'], ['mail', 'E-mail', 'mail'], ['github', 'GitHub sign-in', 'git'], ['sso', 'Single sign-on', 'id'], ['log', 'Server log', 'log']];
const serverPage = (active, title, sub, actions, ...body) => mount(layout(null, chips(SERVER, '/server', active), pageHead((SERVER.find(([k]) => k === active) || [])[2], title, sub, actions), h('div', { class: 'pane' }, ...body)));
const size = (n) => (n >= 1e9 ? (n / 1e9).toFixed(1) + ' GB' : n >= 1e6 ? (n / 1e6).toFixed(1) + ' MB' : Math.max(1, Math.round(n / 1000)) + ' kB');

async function pageServer(tab) {
  if (!S.me.server_admin) return go('/');
  return ({ '': serverStatus, accounts: serverAccounts, orgs: serverOrgs, sso: serverSSO, guide: serverGuide, mail: serverMail, github: serverGitHub, log: serverLog }[tab] || (() => go('/server')))();
}

async function serverStatus() {
  const d = await api('GET', '/admin/status'), fact = (k, ...v) => h('div', null, h('dt', null, k), h('dd', null, ...v)), b = d.backup || {};
  const set = (k) => async (e) => { try { await api('PUT', '/admin/settings', { [k]: e.target.value }); S.cfg = null; S.cfg = await api('GET', '/config'); toast('Saved'); } catch (x) { fail(x); serverStatus(); } };
  const up = d.uptime < 3600 ? Math.round(d.uptime / 60) + ' min' : d.uptime < 172800 ? Math.round(d.uptime / 3600) + ' hours' : Math.round(d.uptime / 86400) + ' days';
  serverPage('', 'Server', `envx ${d.version}, running for ${up}`, null,
    d.warnings.length ? h('div', null, d.warnings.map((w) => h('p', { class: 'live-note' + (w.level === 'bad' ? ' bad' : '') }, icon('warn'), w.text))) : h('p', null, h('span', { class: 'yes' }, icon('check')), ' Nothing needs you.'),
    h('div', { class: 'figs' }, figure('people', num(d.users), 'Accounts', null, '/server/accounts', 'ink'), figure('layers', num(d.orgs), 'Organizations', null, '/server/orgs'), figure('folder', num(d.projects), 'Projects'), figure('code', num(d.variables), 'Variables')),
    section('Who can come in', null, null, h('div', { class: 'rule' }, h('div', null, h('label', { for: 'r-signup' }, 'New accounts'), h('p', { class: 'muted small' }, 'On the internet, keep this on invitation only.')), h('div', { class: 'ctl' }, pick([['invite', 'By invitation only'], ['open', 'Anybody can sign up']], d.signup, { id: 'r-signup', onchange: set('signup') }))),
      h('div', { class: 'rule' }, h('div', null, h('label', { for: 'r-orgs' }, 'New organizations'), h('p', { class: 'muted small' }, 'A company usually needs only one.')), h('div', { class: 'ctl' }, pick([['anyone', 'Everybody can create one'], ['admin', 'Only server admins']], d.org_create, { id: 'r-orgs', onchange: set('org_create') })))),
    section('Backup', b.hours ? `Every ${plural(b.hours, 'hour')}, the last ${b.keep} are kept in ${b.dir}.` : 'Automatic backups are off. Set ENVX_BACKUP_DIR to turn them on.', b.dir ? btn('Back up now', async () => { const r = await api('POST', '/admin/backup'); if (!r.ok) throw new Error(r.error || 'The backup failed'); toast(`Saved ${size(r.bytes)}`); serverStatus(); }) : null,
      h('dl', { class: 'facts' }, fact('Last one', b.last_at ? when(b.last_at) : 'never', b.last_error ? h('span', { class: 'warned small' }, icon('warn'), b.last_error) : null), fact('Files', num(b.files)), fact('Database', size(d.db_bytes)), fact('Free space', d.disk_free ? size(d.disk_free) : 'unknown')), h('p', { class: 'muted small' }, 'A backup is useless without the master key. Keep a copy of the key somewhere else.')),
    section('Set up', null, null, h('dl', { class: 'facts' }, fact('Address', d.public_url || 'not set'), fact('E-mail', linkTo('/server/mail', d.email ? 'on' : 'off, set it up')), fact('GitHub sign-in', linkTo('/server/github', d.github ? 'on' : 'off, set it up')), fact('Single sign-on', linkTo('/server/sso', d.sso ? 'on' : 'off')), fact('Master key', d.key.source === 'file' ? 'in a file next to the data' : 'from the environment', h('span', { class: 'muted small block' }, (d.key.id || '') + (d.key.rotated_at ? ', replaced ' + day(d.key.rotated_at) : ''))))));
}

async function serverAccounts() {
  const list = h('div'), find = h('input', { type: 'search', id: 'find', placeholder: 'Find an account', 'aria-label': 'Find an account' }); let wait;
  const draw = async () => {
    const { users } = await api('GET', '/admin/users?q=' + enc(find.value.trim()));
    list.replaceChildren(table(['Account', 'Signs in with', 'Organizations', 'Last active', ''], users.map((u) => [h('div', null, h('b', null, u.name || u.email), u.server_admin ? [' ', pill('server admin')] : null, u.disabled ? [' ', pill('disabled', 'gray')] : null, h('div', { class: 'muted small' }, u.email)), h('div', null, [u.password ? 'password' : null, ...u.identities].filter(Boolean).join(', ') || '—', u.two_factor ? h('div', { class: 'muted small' }, 'with two-factor') : null), u.orgs.filter((o) => !o.personal).map((o) => o.name).join(', ') || '—', when(u.last_active), h('button', { type: 'button', class: 'sm', onclick: () => manage(u) }, 'Manage')]), ['people', 'Nobody matches.']));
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
  serverPage('orgs', 'Organizations', `${plural(team.length, 'organization')}, and ${plural(orgs.length - team.length, 'personal workspace')}. You see their size, never their variables.`, null, table(['Organization', 'Owners', 'People', 'Projects', 'Variables', 'Last active'], team.map((o) => [h('div', null, h('b', null, o.name), h('div', { class: 'muted small' }, o.slug)), o.owners.join(', ') || '—', num(o.members), num(o.projects), num(o.variables), when(o.last_active)]), ['building', 'No organization yet.']));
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
  const load = async () => { const d = await api('GET', '/admin/audit?limit=100' + (all.length ? '&before=' + all[all.length - 1].id : '')); all = all.concat(d.events); box.replaceChildren(table(['When', 'Who', 'What', 'Where'], eventRows(all), ['activity', 'Nothing yet.'])); more.replaceChildren(d.more ? btn('Show older', load) : ''); };
  serverPage('log', 'Server log', 'Sign-ins, accounts and settings. What happens inside an organization is in its own activity log.', null, box, more); await load();
}

// ---------- after the first start ----------
const GUIDE = {
  https: ['Use your own address with https', 'Point your domain at this server and set ENVX_PUBLIC_URL. Without https, passwords travel in the open.', () => h('a', { class: 'btn', href: 'https://github.com/brittytino/envx/blob/main/docs/GETTING-STARTED.md#2-your-domain', target: '_blank', rel: 'noopener noreferrer' }, 'How to')],
  '2fa': ['Protect your own account', 'You run this server, so a stolen password must not be enough. It takes a minute.', () => linkBtn('/account', 'Turn on two-factor')],
  mail: ['Set up e-mail', 'For invitations, password resets and alerts. Gmail, Brevo or Resend are free for a small team.', () => linkBtn('/server/mail', 'Set up')],
  signin: ['Let people sign in with GitHub or your company account', 'Without it everybody has a password, and that is fine too.', () => h('div', { class: 'row' }, linkBtn('/server/github', 'GitHub'), linkBtn('/server/sso', 'Single sign-on'))],
  org: ['Create your organization', 'It holds the projects and the people of your team.', () => h('button', { type: 'button', onclick: newOrgModal }, 'Create')],
  people: ['Invite your team', 'You choose the role: members change dev and stage, admins change everything.', (s) => (s.org ? linkBtn(`/o/${s.org}/admin/people`, 'Invite') : null)],
  project: ['Add your first project', 'Usually one git repo. Paste a .env, or let the envx command find them all.', (s) => linkBtn(s.org ? '/o/' + s.org : '/', 'Add')],
  backup: ['Turn on backups', 'Set ENVX_BACKUP_DIR. Then copy the backups to another machine, and the master key into your password manager: on this server alone, they are lost together with it.', () => linkBtn('/server', 'Look')],
  claude: ['Connect Claude', 'Ask it what is missing in main, or let it create a new secret. It sees names, not values.', () => linkBtn('/account', 'Connect')],
};
function guideNote(g) {
  const next = g.steps.find((s) => !s.done && !s.optional), done = g.steps.filter((s) => s.done).length;
  return h('div', { class: 'guide' }, h('div', { class: 'grow' }, h('b', null, 'Next: ' + GUIDE[next.id][0]), h('p', { class: 'muted small' }, `${done} of ${g.steps.length} steps to set up this server are done.`)), linkBtn('/server/guide', 'Continue', null, 'primary'));
}
async function serverGuide() {
  const g = await api('GET', '/admin/guide');
  serverPage('guide', g.left ? 'Getting started' : 'Everything is set up', g.left ? `${plural(g.left, 'step')} left until your team can work with it.` : 'Your team can work with envx. You can come back here at any time.', g.left ? btn(g.hidden ? 'Remind me again' : 'Don’t remind me', async () => { await api('POST', '/admin/guide/' + (g.hidden ? 'show' : 'hide')); serverGuide(); }, 'sm ghost') : null,
    h('ol', { class: 'steps' }, g.steps.map((s, i) => h('li', { class: s.done ? 'done' : '' }, h('span', { class: 'n' }, s.done ? icon('check') : String(i + 1)), h('div', null, h('h3', null, GUIDE[s.id][0], s.optional && !s.done ? [' ', pill('optional', 'gray')] : null), s.done ? null : [h('p', { class: 'muted' }, GUIDE[s.id][1]), GUIDE[s.id][2](s)])))));
}

const MAILERS = {
  brevo: ['Brevo', 'smtp-relay.brevo.com', 587, 'Free for about 300 mails a day, enough for most teams.', 'In Brevo, open SMTP & API and create an SMTP key. The username is the login shown there, not your own address. Add your from address under Senders first.', 'https://app.brevo.com/settings/keys/smtp'],
  gmail: ['Gmail or Google Workspace', 'smtp.gmail.com', 587, 'Free for a few hundred mails a day. Good to start with.', 'Turn on 2-Step Verification, then create an app password. The username is your Gmail address, and mails come from it.', 'https://myaccount.google.com/apppasswords'],
  resend: ['Resend', 'smtp.resend.com', 587, 'Free for about 100 mails a day. You need your own domain.', 'The username is the word resend, the password is an API key.', 'https://resend.com/api-keys'],
  ses: ['Amazon SES', '', 587, 'You pay for what you send, about $0.10 for 1,000 mails. A good choice for a large organization on AWS.', 'Create SMTP credentials in SES, copy the endpoint of your region, and ask Amazon to take you out of the sandbox.', 'https://console.aws.amazon.com/ses/'],
  other: ['Another mail server', '', 587, 'Anything that speaks SMTP: Microsoft 365, Postmark, Mailgun, SendGrid, your own.', 'Your provider’s help page lists these under “SMTP”.', ''],
};
async function serverMail() {
  const d = await api('GET', '/admin/mail'), env = d.source === 'environment', known = Object.entries(MAILERS).find(([, m]) => m[1] && m[1] === d.host), kind = pick(Object.entries(MAILERS).map(([k, m]) => [k, m[0]]), known ? known[0] : d.host ? (d.host.includes('amazonaws') ? 'ses' : 'other') : 'brevo', { disabled: env });
  const i = (v, p) => h('input', { value: v ?? '', disabled: env, autocomplete: 'off', ...p }), host = i(d.host), port = i(d.port || 587, { type: 'number', min: 1, max: 65535 }), user = i(d.user), pw = i('', { type: 'password', autocomplete: 'new-password', placeholder: d.has_password ? 'empty keeps the current one' : '' }), from = i(d.from, { type: 'email', placeholder: 'envx@' + (/[a-z]\.[a-z]+$/.test(location.hostname) ? location.hostname.split('.').slice(-2).join('.') : 'example.com') });
  const help = h('div'), form = () => ({ host: host.value, port: +port.value, user: user.value, password: pw.value, from: from.value });
  const draw = (fresh) => { const m = MAILERS[kind.value]; if (fresh) { host.value = m[1]; port.value = m[2]; user.value = kind.value === 'resend' ? 'resend' : ''; } help.replaceChildren(h('p', null, m[3]), h('p', { class: 'muted small' }, m[4], ' ', m[5] ? h('a', { href: m[5], target: '_blank', rel: 'noopener noreferrer' }, 'Open ' + m[0]) : null)); };
  kind.onchange = () => draw(true); draw(!d.host && !env);
  const test = btn('Send me a test', async () => { const r = await api('POST', '/admin/mail/test', env ? {} : form()); toast('Sent to ' + r.to + '. Look in your spam folder too.'); });
  serverPage('mail', 'E-mail', 'envx sends invitations, password resets and alerts through a mail server that you choose. Without one, you copy the links and send them yourself.', d.source === 'settings' ? btn('Turn off', () => confirmBox('Turn off e-mail?', 'Invitations become links that you send yourself, and nobody can reset a password on their own.', 'Turn off', async () => { await api('DELETE', '/admin/mail'); S.cfg = await api('GET', '/config'); serverMail(); }), 'danger') : null,
    env ? h('p', { class: 'live-note' }, d.problem || 'These settings come from the server’s environment variables. Change them there.') : null,
    d.source && !d.public_url ? h('p', { class: 'live-note bad' }, icon('warn'), 'ENVX_PUBLIC_URL is not set, so envx doesn’t know which address to put in mails. It sends none until you set it.') : null,
    d.enabled ? h('p', null, h('span', { class: 'yes' }, icon('check')), ' E-mail is on.') : null,
    h('div', { class: 'narrowform', style: 'margin-top:1.4rem' }, env ? null : [field('Send with', kind), help], h('div', { class: 'two' }, field('Mail server', host), field('Port', port, 'Usually 587. If your host blocks it, try 2525 or 465.')), field('Username', user), field('Password or key', pw), field('Mails come from', from, 'Your provider has to know this address, or it refuses to send.'),
      h('div', { class: 'row' }, env ? null : btn('Save', async () => { await api('PUT', '/admin/mail', form()); S.cfg = await api('GET', '/config'); toast('Saved'); serverMail(); }, 'primary'), test)));
}

async function serverGitHub() {
  const d = await api('GET', '/admin/github'), env = d.source === 'environment', cid = h('input', { class: 'mono', value: d.client_id || '', disabled: env, autocomplete: 'off' }), sec = h('input', { type: 'password', autocomplete: 'off', disabled: env, placeholder: d.client_id ? 'empty keeps the current one' : '' });
  serverPage('github', 'GitHub sign-in', 'Adds “Continue with GitHub” to the sign-in page. People still need an invitation, and envx never sees their code.', d.source === 'settings' ? btn('Turn off', () => confirmBox('Turn off GitHub sign-in?', 'People who only use GitHub can’t sign in until they set a password.', 'Turn off', async () => { await api('DELETE', '/admin/github'); S.cfg = await api('GET', '/config'); serverGitHub(); }), 'danger') : null,
    env ? h('p', { class: 'live-note' }, 'These settings come from the server’s environment variables. Change them there.') : d.enabled ? h('p', null, h('span', { class: 'yes' }, icon('check')), ' GitHub sign-in is on.') : null,
    h('ol', { class: 'steps' }, h('li', null, h('span', { class: 'n' }, '1'), h('div', null, h('h3', null, 'Create an OAuth app on GitHub'), h('p', { class: 'muted' }, 'It is free. For a team, create it in your GitHub organization, under Settings, Developer settings.'), h('a', { class: 'btn', href: d.new_app_url, target: '_blank', rel: 'noopener noreferrer' }, 'Open GitHub'))),
      h('li', null, h('span', { class: 'n' }, '2'), h('div', null, h('h3', null, 'Copy these two addresses into the form there'), h('p', { class: 'muted small' }, 'Homepage URL'), command(d.homepage), h('p', { class: 'muted small' }, 'Authorization callback URL'), command(d.callback_url))),
      h('li', null, h('span', { class: 'n' }, '3'), h('div', { class: 'narrowform' }, h('h3', null, 'Bring back the ID and a secret'), h('p', { class: 'muted' }, 'Choose “Generate a new client secret” on GitHub. envx checks both before it saves them.'), field('Client ID', cid), field('Client secret', sec), env ? null : btn(d.enabled ? 'Check and save' : 'Check and turn on', async () => { await api('PUT', '/admin/github', { client_id: cid.value, client_secret: sec.value }); S.cfg = await api('GET', '/config'); toast('GitHub sign-in is on'); serverGitHub(); }, 'primary')))));
}
