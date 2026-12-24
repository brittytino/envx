'use strict';
/* Settings of one project. */

const card = (title, sub, ...body) => h('div', { class: 'card stack' }, h('h2', null, title), sub ? h('p', { class: 'muted small' }, sub) : null, ...body);
function settingsLayout(parts) {
  parts = parts.filter((p) => p && p[1]);
  return h('div', { class: 'split' }, h('nav', { 'aria-label': 'Settings' }, parts.map(([name, el]) => h('button', { type: 'button', class: 'ghost', onclick: () => el.scrollIntoView({ behavior: matchMedia('(prefers-reduced-motion:reduce)').matches ? 'auto' : 'smooth' }) }, name))),
    h('div', { class: 'stack' }, parts.map(([, el]) => el)));
}
// Cards that load on their own: one that fails doesn't take the page with it.
function loading(cardEl, load) {
  const box = h('div', { class: 'stack' }); cardEl.append(box);
  const draw = async () => { try { box.replaceChildren(...[await load(draw)].flat().filter(Boolean)); } catch (e) { box.replaceChildren(none(e.net ? 'plug' : 'warn', e.message), btn('Try again', draw, 'sm')); } };
  draw();
  return cardEl;
}

async function pageSettings(org, proj, meta) {
  const base = `/orgs/${enc(org)}/projects/${enc(proj)}`;
  const isAdmin = rank(meta.role) >= rank('admin'), personal = meta.org.personal;
  const refresh = () => pageProject(org, proj, 'settings', new URLSearchParams());
  const envName = (slug) => (meta.envs.find((e) => e.slug === slug) || {}).name || slug;
  const envPick = (first) => pick([...(first ? [['', first]] : []), ...meta.envs.map((e) => [e.slug, e.name])], first ? '' : (meta.envs[meta.envs.length - 1] || {}).slug);
  const svcPick = (first) => pick([['', first], ...meta.services.map((s) => [s.name, s.name])]);

  const name = h('input', { value: meta.project.name, maxlength: 80 }), repo = h('input', { value: meta.project.repo_url, placeholder: 'https://github.com/acme/shop' });
  const general = isAdmin ? card('Name and repository', null, field('Name', name, `The short name “${proj}” stays, because every repo’s .envx.json uses it.`), field('Repository URL', repo, 'Only a label. envx never opens your code.'),
    btn('Save', async () => { await api('PATCH', base, { name: name.value, repo_url: repo.value }); toast('Saved'); refresh(); })) : null;

  // ---- services
  const sn = h('input', { placeholder: 'api' }), sp = h('input', { placeholder: 'apps/api' });
  const services = card('Services', 'For a repo with several apps: one service per folder that is deployed on its own. The envx command picks the right one from the folder you are in.',
    meta.services.length ? table(['Service', 'Folder', ''], meta.services.map((s) => [h('b', { class: 'mono' }, s.name), h('span', { class: 'mono' }, s.path || 'whole repo'), rank(meta.role) >= rank('member') ? h('div', { class: 'row tight' },
      h('button', { type: 'button', class: 'sm', onclick: () => { const p = h('input', { value: s.path, class: 'mono' }); modal('Folder of ' + s.name, field('Folder, from the top of the repo', p), (close) => [h('button', { type: 'button', onclick: close }, 'Cancel'), btn('Save', async () => { await api('PATCH', `${base}/services/${enc(s.name)}`, { path: p.value }); close(); refresh(); }, 'primary')]); } }, 'Edit'),
      isAdmin ? h('button', { type: 'button', class: 'sm danger', onclick: () => confirmBox('Delete ' + s.name + '?', 'It goes to the trash with its variables and can be restored for 30 days.', 'Delete', async () => { await api('DELETE', `${base}/services/${enc(s.name)}`); refresh(); }) }, 'Delete') : null) : '']))
      : none('layers', 'No services. This project has one set of variables for the whole repo.'),
    rank(meta.role) >= rank('member') ? h('div', { class: 'row foot' }, h('div', { class: 'grow' }, field('New service', sn)), h('div', { class: 'grow' }, field('Folder', sp)), btn('Add', async () => { await api('POST', `${base}/services`, { name: sn.value, path: sp.value }); refresh(); })) : null);

  // ---- environments
  const en = h('input', { placeholder: 'QA' });
  const set = (e, body, undo) => async (ev) => { try { await api('PATCH', `${base}/envs/${e.slug}`, body(ev)); toast('Saved'); } catch (x) { fail(x); refresh(); } };
  const roleSel = (e, k) => pick([['viewer', 'Everyone'], ['member', 'Members'], ['admin', 'Admins'], ['owner', 'Owners']], e[k], { class: 'sm', 'aria-label': `Who can ${k === 'read_role' ? 'read' : 'change'} ${e.name}`, disabled: !e.can_manage, onchange: set(e, (ev) => ({ [k]: ev.target.value })) });
  const envs = card('Environments', personal ? 'The steps your variables take.' : 'Who can read and change each step. With approval on, a second person confirms every change, and members can propose changes even where they can’t save directly.',
    table(personal ? ['Environment', ''] : ['Environment', 'Can read', 'Can change', 'Approval', ''], meta.envs.map((e, i) => [h('b', null, e.name),
      ...(personal ? [] : [roleSel(e, 'read_role'), roleSel(e, 'write_role'), h('input', { type: 'checkbox', 'aria-label': 'Changes to ' + e.name + ' need a second person', title: e.approval_by_policy ? 'The organization’s rules ask for this' : null, checked: e.approval, disabled: !e.can_manage || e.approval_by_policy, onchange: set(e, (ev) => ({ approval: ev.target.checked })) })]),
      isAdmin ? h('div', { class: 'row tight' }, i ? iconBtn('up', `Move ${e.name} one step earlier`, async () => { try { await api('PATCH', `${base}/envs/${e.slug}`, { move: -1 }); refresh(); } catch (x) { fail(x); } }) : null,
        h('button', { type: 'button', class: 'sm', onclick: () => { const n = h('input', { value: e.name, maxlength: 40 }); modal('Rename ' + e.name, field('Name', n, `Commands keep using “${e.slug}”.`), (close) => [h('button', { type: 'button', onclick: close }, 'Cancel'), btn('Save', async () => { await api('PATCH', `${base}/envs/${e.slug}`, { name: n.value }); close(); refresh(); }, 'primary')]); } }, 'Rename'),
        e.can_manage ? h('button', { type: 'button', class: 'sm danger', onclick: () => confirmBox('Delete ' + e.name + '?', 'It goes to the trash with all its variables and can be restored for 30 days.', 'Delete', async () => { await api('DELETE', `${base}/envs/${e.slug}`); refresh(); }) }, 'Delete') : null) : ''])),
    isAdmin ? h('div', { class: 'row foot' }, h('div', { class: 'grow' }, field('New environment', en)), btn('Add', async () => { await api('POST', `${base}/envs`, { name: en.value }); refresh(); })) : null);

  // ---- who
  const access = isAdmin && !personal ? loading(card('Who can open this project', null), async (again) => {
    const d = await api('GET', base + '/access');
    const put = async (body) => { try { await api('PUT', base + '/access', body); toast('Saved'); } catch (e) { fail(e); } again(); };
    const mode = (v, t, sub) => h('label', { class: 'check top' }, h('input', { type: 'radio', name: 'restricted', checked: d.restricted === v, onchange: () => put({ restricted: v }) }), h('span', null, t, h('span', { class: 'muted small block' }, sub)));
    const taken = new Set(d.given.map((g) => g.kind + g.id));
    const who = pick([['', 'Choose…'], ...d.groups.filter((g) => !taken.has('group' + g.id)).map((g) => ['group:' + g.id, `Group ${g.name} (${g.members})`]), ...d.people.filter((p) => !taken.has('user' + p.id)).map((p) => ['user:' + p.id, p.email])]);
    const role = pick(['viewer', 'member', 'admin'], 'member');
    return [h('div', { role: 'radiogroup' }, mode(false, 'Everyone in ' + meta.org.name, 'With the role they have in the organization. Guests still have to be added.'), mode(true, 'Only people who are added here', 'Admins of the organization can always open it.')),
      table(['Added', 'Role here', ''], d.given.map((g) => [h('div', null, h('b', null, g.kind === 'group' ? 'Group ' + g.label : g.name || g.label), g.kind === 'user' ? h('div', { class: 'muted small' }, g.label) : null),
        pick(['viewer', 'member', 'admin'], g.role, { class: 'sm', 'aria-label': 'Role of ' + g.label, onchange: (e) => put({ kind: g.kind, id: g.id, role: e.target.value }) }), h('button', { type: 'button', class: 'sm danger', onclick: () => put({ kind: g.kind, id: g.id, role: '' }) }, 'Remove')]), ['people', 'Nobody was added on their own.']),
      h('div', { class: 'row foot' }, h('div', { class: 'grow' }, field('Add a person or group', who)), field('Role', role), btn('Add', async () => { const [kind, id] = who.value.split(':'); if (id) await put({ kind, id, role: role.value }); }))];
  }) : null;

  // ---- CI without a stored token
  const trusts = isAdmin ? loading(card('CI without a token', 'GitHub Actions and GitLab can prove which repo a job belongs to. Allow yours here and the job gets a key that lasts 15 minutes. There is nothing to store, leak or renew.'), async (again) => {
    const d = await api('GET', base + '/trusts');
    const what = (t) => ({ github: 'GitHub', gitlab: 'GitLab' }[t.provider] || t.issuer);
    return [table(['Repo', 'Gets', 'Last used', ''], d.trusts.map((t) => [h('div', null, h('b', { class: 'mono' }, t.repo), h('div', { class: 'muted small' }, what(t) + (t.ref ? ' · ' + t.ref : ' · any branch'))), `${envName(t.env)} · ${t.service || 'every service'}`, when(t.last_used),
      h('button', { type: 'button', class: 'sm danger', onclick: () => confirmBox('Stop trusting ' + t.repo + '?', 'Its CI jobs can’t read variables any more.', 'Stop', async () => { await api('DELETE', `${base}/trusts/${t.id}`); again(); }) }, 'Remove')]), ['git', 'No CI is allowed in yet.']),
      h('div', null, h('button', { type: 'button', onclick: () => trustModal(d.audience, again) }, icon('plus'), 'Allow a repo'))];
  }) : null;
  function trustModal(audience, done) {
    const prov = pick([['github', 'GitHub Actions'], ['gitlab', 'GitLab CI'], ['custom', 'Something else']], 'github', { onchange: () => { more.hidden = prov.value !== 'custom'; } });
    const guess = (meta.project.repo_url || '').replace(/^https?:\/\/[^/]+\//, '').replace(/\.git$/, '');
    const r = h('input', { class: 'mono', value: guess, placeholder: 'acme/shop' }), ref = h('input', { class: 'mono', placeholder: 'main' }), iss = h('input', { class: 'mono', placeholder: 'https://ci.example.com' });
    const env = envPick(), sv = svcPick('Every service'), more = h('div', { hidden: true }, field('Address of the issuer', iss));
    modal('Allow a repo', h('div', null, field('Where does your CI run?', prov), more, field('Repository', r), field('Only from this branch or tag (optional)', ref, 'Leave it empty for any branch. For main, name the branch, or anybody who can push a branch can read it. Pull requests only get in with the word pull_request here: use that for dev only, because their code can read every value.'), h('div', { class: 'two' }, field('Environment', env), field('Service', sv))),
      (close) => [h('button', { type: 'button', onclick: close }, 'Cancel'), btn('Allow', async () => {
        const made = await api('POST', base + '/trusts', { provider: prov.value, issuer: iss.value, repo: r.value, ref: ref.value, env: env.value, service: sv.value }); close(); done();
        const warn = made.warning ? h('p', { class: 'live-note bad' }, icon('warn'), made.warning) : null;
        const yaml = `permissions:\n  id-token: write\n  contents: read\nsteps:\n  - uses: brittytino/envx@${/^\d+\.\d+\.\d+$/.test(S.cfg.version) ? 'v' + S.cfg.version : 'main'}\n    with:\n      server: ${location.origin}\n      project: ${org}/${proj}\n      env: ${env.value}`;
        if (prov.value === 'github') modal('Put this in your workflow', h('div', null, h('p', { class: 'muted' }, 'No secret is needed. The job proves by itself that it belongs to your repo.'), warn, h('pre', null, yaml)), (c) => [btn('Copy', () => copy(yaml), '', 'copy'), h('button', { type: 'button', class: 'primary', onclick: c }, 'Done')]);
        else modal('In your CI job', h('div', null, h('p', { class: 'muted' }, 'Ask your CI for an ID token with this audience and put it in ENVX_OIDC_TOKEN. envx does the rest.'), command(audience), warn), (c) => [h('button', { type: 'button', class: 'primary', onclick: c }, 'Done')]);
      }, 'primary')]);
  }

  // ---- tokens
  const tokens = isAdmin ? loading(card('Access tokens', 'For servers, and for CI that can’t use the option above. A token can only read.'), async (again) => {
    const d = await api('GET', base + '/tokens');
    return [table(['Token', 'Opens', 'Expires', ''], d.tokens.map((t) => [h('div', null, h('b', null, t.name), h('div', { class: 'muted small' }, 'used ', when(t.last_used), t.allowed_ips.length ? ' · ' + t.allowed_ips.join(', ') : ''), tokenIssues(t)), `${t.env ? envName(t.env) : 'every environment'} · ${t.service || 'every service'}`, t.expires_at ? until(t.expires_at) : 'never',
      h('button', { type: 'button', class: 'sm danger', onclick: () => revokeToken(`${base}/tokens/${t.id}`, t, again) }, 'Revoke')]), ['key', 'No tokens.']),
      h('div', null, h('button', { type: 'button', onclick: () => tokenModal(d.max_days, again) }, icon('plus'), 'New token'))];
  }) : null;
  function tokenModal(max, done) {
    const n = h('input', { placeholder: 'production-server', maxlength: 80 }), env = envPick('Every environment'), sv = pick([['', 'Every service'], ['shared', 'Shared variables only'], ...meta.services.map((s) => [s.name, s.name])]);
    if (meta.envs.length) env.value = meta.envs[meta.envs.length - 1].slug;
    const days = pick([7, 30, 90, 180, 365].filter((x) => !max || x <= max).concat(max && ![7, 30, 90, 180, 365].includes(max) ? [max] : []).map((x) => [x, plural(x, 'day')]).concat(max ? [] : [[0, 'Never']]), max && max < 90 ? max : 90);
    const ips = h('input', { class: 'mono', placeholder: '203.0.113.7, 10.0.0.0/8' });
    modal('New token', h('div', null, field('Name', n, 'Say where it is used, so you know what breaks when you revoke it.'), h('div', { class: 'two' }, field('Environment', env), field('Service', sv)), h('div', { class: 'two' }, field('Expires after', days), field('Only from these addresses (optional)', ips))),
      (close) => [h('button', { type: 'button', onclick: close }, 'Cancel'), btn('Create', async () => {
        const r = await api('POST', base + '/tokens', { name: n.value, env: env.value, service: sv.value, expires_days: +days.value, allowed_ips: ips.value.split(/[\s,]+/).filter(Boolean) });
        close(); done(); secretBox('Your token', 'Copy it now. It is not shown again.', r.token, h('p', { class: 'small muted' }, `Set ENVX_SERVER to ${location.origin} and ENVX_TOKEN to this, then run: envx run -- your command`));
      }, 'primary')]);
  }

  // ---- your repo
  const pf = JSON.stringify({ server: location.origin, org, project: proj, services: Object.fromEntries(meta.services.filter((s) => s.path).map((s) => [s.name, s.path])) }, null, 2);
  const setup = card('Use it in your repo', null, command(`envx login --server ${location.origin}\ncd your-repo\nenvx init --org ${org} --project ${proj}\nenvx run -- npm run dev`),
    h('details', null, h('summary', null, 'The file that belongs in git'), h('p', { class: 'muted small' }, '.envx.json says which project this is. It has no secrets.'), command(pf)));

  // ---- safety
  const key = isAdmin ? card('Encryption key', 'Each project has its own key. Make a new one if a copy of the database may have leaked. Nothing changes for your team.',
    btn('Make a new key', () => confirmBox('Make a new key?', 'All values, old versions included, are encrypted again. It takes a moment.', 'Make a new key', async () => { const r = await api('POST', base + '/rotate-key'); toast(`Done. ${plural(r.values, 'value')} encrypted again.`); }))) : null;
  const trash = isAdmin ? loading(card('Trash', 'Deleted environments and services stay here for 30 days.'), async (again) => trashTable(org, (await api('GET', base + '/trash')).items, () => { again(); refresh(); })) : null;
  const danger = isAdmin ? card('Delete project', 'It goes to the trash of the organization and can be restored for 30 days. Tokens and CI stop working right away.', h('button', { type: 'button', class: 'danger', onclick: () => confirmBox('Delete ' + meta.project.name + '?', 'Every environment goes with it. An admin can restore it for 30 days.', 'Delete project', async () => { await api('DELETE', base); go('/o/' + org); }, proj) }, 'Delete this project')) : null;

  mount(layout(org, ...projectHead(org, proj, meta, 'settings'), settingsLayout([['Your repo', setup], ['Services', services], ['Environments', envs], ['Who can open it', access], ['CI without a token', trusts], ['Tokens', tokens], ['Hosting providers', hostingCard(base, meta, isAdmin)], ['GitHub secrets', githubCard(base, meta, isAdmin)], ['Notifications', webhooksCard(base, isAdmin)], ['Name', general], ['Encryption key', key], ['Trash', trash], ['Delete', danger]])));
}

const ISSUES = { expired: 'expired', expiring: 'expires soon', no_expiry: 'never expires', unused: 'not used', owner_left: 'its owner left', too_long: 'lasts longer than allowed' };
const tokenIssues = (t) => (t.issues.length ? h('div', { class: 'warned small' }, icon('warn'), t.issues.map((i) => ISSUES[i] || i).join(', ')) : null);
const revokeToken = (path, t, done) => confirmBox('Revoke ' + t.name + '?', t.last_used ? `It was used ${ago(t.last_used)}. Whatever uses it stops getting variables right away.` : 'It was never used.', 'Revoke', async () => { await api('DELETE', path); toast('Revoked'); done(); });

function trashTable(org, items, done) {
  const KIND = { project: 'Project', env: 'Environment', service: 'Service' };
  const restore = (t) => async () => {
    try { await api('POST', `/orgs/${enc(org)}/trash/${t.id}/restore`, {}); toast(t.title + ' is back'); done(); } catch (e) {
      if (e.why !== 'name_taken') throw e;
      const n = h('input', { value: t.title + ' restored' });
      modal('Choose another name', h('div', null, h('p', { class: 'muted' }, e.message), field('Name', n)), (close) => [h('button', { type: 'button', onclick: close }, 'Cancel'), btn('Restore', async () => { await api('POST', `/orgs/${enc(org)}/trash/${t.id}/restore`, { name: n.value }); close(); done(); }, 'primary')]);
    }
  };
  return table(['What', 'Deleted', 'Gone for good', ''], items.map((t) => [h('div', null, h('b', null, t.title), h('div', { class: 'muted small' }, KIND[t.kind] + (t.kind === 'project' ? '' : ' of ' + t.project) + ' · ' + plural(t.variables, 'variable'))), [t.deleted_by + ' · ', when(t.deleted_at)], until(t.purge_at),
    h('div', { class: 'row tight' }, t.can_restore ? btn('Restore', restore(t), 'sm') : null, t.can_purge ? h('button', { type: 'button', class: 'sm danger', onclick: () => confirmBox('Delete ' + t.title + ' for good?', `Its ${plural(t.variables, 'variable')} and all their history are gone after this. Nobody can bring them back.`, 'Delete for good', async () => { await api('DELETE', `/orgs/${enc(org)}/trash/${t.id}`); done(); }, t.name) }, 'Delete for good') : null)]), ['trash', 'The trash is empty.']);
}

// ---------- webhooks of one project ----------
function webhooksCard(base, isAdmin) {
  if (!isAdmin) return null;
  return loading(card('Notifications', 'Tell Slack, Discord or any HTTPS address when variables change. Names only, never values.'), async (again) => {
    const { webhooks } = await api('GET', base + '/webhooks'), url = h('input', { type: 'password', autocomplete: 'off', placeholder: 'https://hooks.slack.com/services/…' });
    return [table(['Goes to', 'Last result', ''], webhooks.map((w) => [w.host, w.last_status ? [w.last_status === 'ok' ? 'delivered' : w.last_status, ' · ', when(w.last_at)] : 'not used yet', h('div', { class: 'row tight' },
      btn('Test', async () => { const r = await api('POST', `${base}/webhooks/${w.id}/test`); toast(r.status === 'ok' ? 'Delivered' : r.status, r.status !== 'ok'); again(); }, 'sm'), btn('Remove', async () => { await api('DELETE', `${base}/webhooks/${w.id}`); again(); }, 'sm danger'))]), ['link', 'Nobody is told yet.']),
      h('div', { class: 'row foot' }, h('div', { class: 'grow' }, field('Webhook address', url)), btn('Add', async () => {
        const r = await api('POST', base + '/webhooks', { url: url.value }); again();
        secretBox('Webhook added', 'For your own endpoint, check the X-Envx-Signature header (HMAC-SHA256 of the body) with this secret. Slack and Discord don’t need it.', r.secret);
      }))];
  });
}

// ---------- GitHub Actions secrets ----------
function githubCard(base, meta, isAdmin) {
  if (!isAdmin) return null;
  const STATE = { ok: 'up to date', queued: 'waiting to be sent', running: 'being sent', error: 'failed' };
  let timer;
  return loading(card('GitHub Actions secrets', 'Copies variables into a repository’s Actions secrets and keeps them up to date, for workflows you can’t change. envx only ever updates or removes secrets it created.'), async (draw) => {
    const st = await api('GET', base + '/github');
    const repo = h('input', { placeholder: 'acme/shop', class: 'mono', value: st.repo || '' }), token = h('input', { type: 'password', autocomplete: 'off', placeholder: st.connected ? 'empty keeps the current one' : 'github_pat_…' });
    const connect = h('div', null, field('Repository', repo), field('GitHub token', token, 'A fine-grained token for this one repository with “Secrets: Read and write”. Add “Administration: Read and write” only if you use GitHub environments. It is stored encrypted and never shown again.'),
      btn(st.connected ? 'Update connection' : 'Connect', async () => { const r = await api('PUT', base + '/github', { repo: repo.value, token: token.value }); toast('Connected to ' + r.repo); draw(); }, st.connected ? '' : 'primary'));
    const cl = st.cleanup, note = cl ? h('p', { class: 'live-note' }, icon('warn'), `${plural(cl.left, 'secret')} in ${cl.repo} still have to be removed.`, cl.error ? ' ' + cl.error : ' envx is on it.') : null;
    if (!st.connected) return [note, connect];
    clearTimeout(timer); // look again while something is on its way
    if (st.targets.some((t) => t.state === 'queued' || t.state === 'running')) timer = setTimeout(() => { if (location.hash.includes('/settings')) draw(); }, 2500);
    const sync = (id) => async () => { await api('POST', base + '/github/sync', id ? { target: id } : {}); toast('On its way to GitHub'); draw(); };
    const rows = table(['From', 'To', 'State', ''], st.targets.map((t) => [h('b', null, `${t.env} · ${t.service || 'shared'}`), [t.github_environment ? 'environment ' + t.github_environment : 'repository secrets', t.prefix ? h('div', { class: 'muted small' }, 'prefix ' + t.prefix) : null],
      h('div', null, h('span', { class: t.state === 'error' ? 'warned' : '' }, t.state === 'error' ? icon('warn') : null, STATE[t.state] || t.last_status || 'not sent yet'), h('div', { class: 'muted small' }, t.state === 'error' ? [t.last_status, t.retry_at ? [' · next try ', when(t.retry_at)] : ''] : [plural(t.synced, 'secret'), t.last_sync_at ? [' · ', when(t.last_sync_at)] : '']), leftOut(t.skipped || [], 'GitHub'), (t.skipped || []).length ? h('div', null, t.skipped.some((k) => k.why === 'exists') ? btn('Replace the ones in GitHub', async () => { await api('PATCH', `${base}/github/targets/${t.id}`, { replace: true }); toast('On its way to GitHub'); draw(); }, 'sm') : null) : null),
      h('div', { class: 'row tight' }, h('label', { class: 'check small', style: 'margin:0' }, h('input', { type: 'checkbox', checked: t.auto, onchange: async (e) => { try { await api('PATCH', `${base}/github/targets/${t.id}`, { auto: e.target.checked }); toast('Saved'); } catch (x) { fail(x); draw(); } } }), 'Automatic'), btn('Send', sync(t.id), 'sm'), h('button', { type: 'button', class: 'sm danger', onclick: () => remove(t) }, 'Remove'))]), ['git', 'Nothing is copied yet. Choose what to send below.']);
    const env = pick(meta.envs.map((e) => [e.slug, e.name]), (meta.envs[meta.envs.length - 1] || {}).slug), svc = pick([['', 'Shared'], ...meta.services.map((s) => [s.name, s.name])]);
    const ghEnv = h('input', { placeholder: 'optional' }), prefix = h('input', { placeholder: 'optional', class: 'mono' }), auto = h('input', { type: 'checkbox', checked: true });
    const purge = (path, title, n, text) => modal(title, h('p', { class: 'muted' }, text), (close) => [h('button', { type: 'button', onclick: close }, 'Cancel'),
      btn('Keep them in GitHub', async () => { await api('DELETE', path); close(); draw(); }), btn('Delete them in GitHub too', async () => { await api('DELETE', path + '?purge=1'); close(); toast('Removed'); draw(); }, 'primary danger-solid')]);
    const remove = (t) => purge(`${base}/github/targets/${t.id}`, 'Stop copying?', t.synced, `What should happen with the ${plural(t.synced, 'secret')} envx created in GitHub?`);
    return [note, h('div', { class: 'row' }, h('b', { class: 'mono' }, st.repo), h('span', { class: 'muted small grow' }, st.token_by ? ['token from ' + st.token_by + ' · ', when(st.token_at)] : ''), st.targets.length ? btn('Send everything now', sync()) : null, h('button', { type: 'button', class: 'danger', onclick: () => purge(base + '/github', 'Disconnect GitHub?', 0, 'Copying stops. What should happen with the secrets envx created in GitHub?') }, 'Disconnect')),
      rows, h('h3', null, 'Copy something else'), h('div', { class: 'two' }, field('Environment', env), field('Service', svc), field('GitHub environment', ghEnv), field('Put this in front of every name', prefix)),
      check('Send again whenever a variable changes', auto), h('div', null, btn('Add', async () => { await api('POST', base + '/github/targets', { env: env.value, service: svc.value, github_environment: ghEnv.value, prefix: prefix.value, auto: auto.checked }); draw(); })),
      h('details', null, h('summary', null, 'Change repository or token'), connect)];
  });
}
