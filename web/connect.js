'use strict';
/* What envx is connected to outside: Claude and other AI apps, and the hosting providers that get copies of variables. */

// ---------- Claude asks to be let in ----------
async function pageConnectApp(query) {
  const show = (art, title, body, actions, tone) => mount(layout(null, scene(art, title, body, actions, { big: true, tone }))), id = query.get('app') || '';
  const over = (text) => show('offline', 'The connection didn’t work', text, linkBtn('/', 'Open envx', 'home'), 'red');
  if (query.get('error')) return over(sentence(query.get('error')) + '.');
  let d; try { d = await api('GET', '/apps/requests/' + enc(id)); } catch (e) { if (e.net || e.status > 499) throw e; return over(e.message + '. Start again from the app.'); }
  const values = h('input', { type: 'checkbox' }), radio = (v, on) => h('input', { type: 'radio', name: 'may', value: v, checked: on });
  const look = radio('look', true), change = radio('change'), opt = (input, title, text) => h('label', { class: 'check top' }, input, h('span', null, h('b', null, title), h('span', { class: 'muted small block' }, text)));
  const answer = (allow) => async () => {
    let r; try { r = await api('POST', '/apps/requests/' + enc(id), { allow, write: change.checked, values: values.checked }); } catch (e) {
      if (e.why !== 'session_old') throw e;
      return show('door', 'Please sign in once more', 'This connection lasts for weeks, so envx wants to be sure it is you. You come back here right after.', btn('Sign in again', () => signOut(location.hash), 'primary'));
    }
    location.href = r.redirect;
  };
  show('link', `Connect ${d.name}?`, [h('p', null, 'It works as you, ', h('b', null, S.me.user.email), ': it reaches the projects you can open, and nothing more. Everything it does is in the activity log.'),
    d.host ? h('p', { class: 'small' }, d.official ? [h('span', { class: 'yes' }, icon('check')), ' '] : null, 'It answers to ', h('b', null, d.host), '.')
      : h('p', { class: 'live-note' }, icon('warn'), 'A program on your computer is asking. Only go on if you just started this yourself.'),
    h('div', { class: 'choices' }, opt(look, 'Look only', 'It sees projects, environments and the names of variables.'), opt(change, 'Look and change', 'It can also set, copy and delete variables. Where a second person has to approve, it can only ask.')),
    h('div', { class: 'choices' }, opt(values, 'Let it read values', 'Values it reads become part of the conversation. Leave this off unless you need it: it can set, compare and copy variables without seeing them.'))],
    [btn('Connect', answer(true), 'primary'), btn('No, cancel', answer(false))]);
}

const SCOPE = { read: 'sees names', write: 'changes variables', values: 'reads values' };
const appScopes = (a) => a.scopes.map((s) => SCOPE[s] || s).join(', ');
function claudeSection() {
  const box = h('div'), draw = async () => {
    const d = await api('GET', '/me/apps');
    box.replaceChildren(...[
      d.apps.length ? table(['App', 'Can', 'Last used', ''], d.apps.map((a) => [h('div', null, h('b', null, a.name), h('div', { class: 'muted small' }, a.host || 'on your computer')), appScopes(a), when(a.last_used || a.created_at), btn('Disconnect', async () => { await api('DELETE', '/me/apps/' + a.id); toast('Disconnected'); draw(); }, 'sm danger')])) : null,
      h('details', { open: !d.apps.length }, h('summary', null, 'Connect Claude'),
        d.public ? null : h('p', { class: 'live-note' }, icon('warn'), 'Claude on the web and on your phone can only reach envx at a public https:// address. Claude Code on this computer works anyway.'),
        h('ol', { class: 'steps' },
          h('li', null, h('span', { class: 'n' }, '1'), h('div', null, h('h3', null, 'Claude on the web, desktop or phone'), h('p', { class: 'muted' }, 'In Claude, open Settings, then Connectors, and choose “Add custom connector”. Give it this address. On a team plan, an owner of the organization adds it first.'), command(d.url))),
          h('li', null, h('span', { class: 'n' }, '2'), h('div', null, h('h3', null, 'Or Claude Code'), h('p', { class: 'muted' }, 'Run this in a terminal, then type /mcp in Claude Code and sign in.'), command(`claude mcp add --transport http envx ${d.url}`))),
          h('li', null, h('span', { class: 'n' }, '3'), h('div', null, h('h3', null, 'Ask it something'), h('p', { class: 'muted' }, '“Which variables does shop have in dev but not in main?” “Which names in this code are missing in envx?” “Make a new SESSION_SECRET for stage.”')))))].filter(Boolean));
  };
  draw().catch(fail);
  return section('Claude and other AI apps', 'Let Claude look after your variables. It sees names, not values, unless you allow it.', null, box);
}

// ---------- hosting providers ----------
const HSTATE = { ok: 'up to date', queued: 'waiting to be sent', running: 'being sent', error: 'failed', held: 'waits with the deployment' };
const placeText = (t) => Object.values(t.place).join(' · ');
function hostingCard(base, meta, isAdmin) {
  if (!isAdmin) return null;
  let timer, providers;
  return loading(card('Hosting providers', 'Sends variables straight to where your app runs, and again whenever they change. envx only ever changes variables it put there itself.'), async (draw) => {
    providers ||= (await api('GET', '/hosting/providers')).providers;
    const { connections } = await api('GET', base + '/hosting'), all = connections.flatMap((c) => c.targets.map((t) => ({ c, t })));
    clearTimeout(timer);
    if (all.some(({ t }) => t.removing || t.state === 'queued' || t.state === 'running')) timer = setTimeout(() => { if (location.hash.includes('/settings')) draw(); }, 2500);
    const at = (t) => `${base}/hosting/targets/${t.id}`, patch = (t, k) => async (e) => { try { await api('PATCH', at(t), { [k]: e.target.checked }); toast('Saved'); } catch (x) { fail(x); } draw(); };
    const remove = ({ c, t }) => modal('Stop sending?', h('p', { class: 'muted' }, `envx put ${plural(t.synced, 'variable')} at ${c.name}. A running app may still need them.`), (close) => [h('button', { type: 'button', onclick: close }, 'Cancel'),
      btn('Keep them there', async () => { await api('DELETE', at(t)); close(); draw(); }), btn('Delete them there too', async () => { const r = await api('DELETE', at(t) + '?purge=1'); close(); toast(r.error || 'Removed', !!r.error); draw(); }, 'primary danger-solid')]);
    const rows = table(['From', 'To', 'State', ''], all.map(({ c, t }) => [h('b', null, `${t.env} · ${t.service || 'shared'}`),
      h('div', null, c.name, h('div', { class: 'muted small wrapany' }, placeText(t), t.prefix ? ` · prefix ${t.prefix}` : '')),
      h('div', null, h('span', { class: ['error', 'held'].includes(t.state) ? 'warned' : '' }, ['error', 'held'].includes(t.state) ? icon('warn') : null, t.removing ? 'being removed' : HSTATE[t.state] || 'not sent yet'),
        h('div', { class: 'muted small wrapany' }, t.state === 'error' ? [t.last_status.replace(/^error: /, ''), t.retry_at ? [' · next try ', until(t.retry_at)] : ''] : t.state === 'held' ? 'The variables are there, but ' + t.last_status.replace(/^held: /, '') : [plural(t.synced, 'variable'), t.last_sync_at ? [' · ', when(t.last_sync_at)] : '', t.deployed_at ? [' · deployed ', when(t.deployed_at)] : '']),
        leftOut(t.skipped, c.name), t.skipped.length ? h('div', null,
          t.skipped.some((k) => k.why === 'exists') ? btn('Replace the ones at ' + c.name, () => confirmBox('Replace them?', `envx writes its own values over what is at ${c.name} now, and looks after these variables from then on. The old values can’t be brought back.`, 'Replace', async () => { await api('POST', at(t) + '/replace', { names: t.skipped.filter((k) => k.why === 'exists').map((k) => k.key) }); draw(); }), 'sm') : null) : null),
      t.removing ? '' : h('div', { class: 'row tight' }, h('label', { class: 'check small', style: 'margin:0' }, h('input', { type: 'checkbox', checked: t.auto, onchange: patch(t, 'auto') }), 'Automatic'), btn('Send', async () => { await api('POST', at(t) + '/sync'); toast('On its way'); draw(); }, 'sm'), h('button', { type: 'button', class: 'sm danger', onclick: () => remove({ c, t }) }, 'Remove'))]), ['up', 'Nothing is sent yet.']);
    const left = connections.filter((c) => c.token_by_left).map((c) => h('p', { class: 'live-note' }, icon('warn'), `The ${c.name} token came from ${c.token_by}, who is not here any more. Replace it.`));
    return [...left, rows, h('div', { class: 'row' }, h('button', { type: 'button', class: connections.length ? '' : 'primary', onclick: () => hostingModal(base, meta, providers, connections, draw) }, icon('plus'), 'Send to a provider'),
      connections.map((c) => h('button', { type: 'button', class: 'sm ghost', onclick: () => tokenModal(c) }, `New ${c.name} token`)))];
    function tokenModal(c) {
      const pv = providers.find((p) => p.id === c.provider), tok = secretInput(pv);
      modal(`New ${c.name} token`, h('div', null, h('p', { class: 'muted small' }, 'The current one comes from ', c.token_by, ', ', when(c.token_at), '.'), field(pv.token, tok, pv.token_help)), (close) => [h('button', { type: 'button', onclick: close }, 'Cancel'), btn('Check and save', async () => { await api('PATCH', `${base}/hosting/${c.id}`, { token: tok.value }); close(); toast('Saved'); draw(); }, 'primary')]);
    }
  });
}
// What wasn't sent. Variables that were there before stay open: until somebody decides, the app runs with the old values.
function leftOut(skipped, where) {
  const there = skipped.filter((k) => k.why === 'exists').length, l = skipped.map((k) => h('div', null, h('b', { class: 'mono' }, k.key), ' ', k.text));
  if (!l.length) return null;
  return h('details', { class: 'small', open: !!there }, h('summary', { class: 'warned' }, there ? `${plural(there, 'variable was', 'variables were')} already at ${where}, so envx left ${there === 1 ? 'it' : 'them'} alone` : plural(l.length, 'variable') + ' left out'), l);
}
const secretInput = (pv) => (pv.id === 'gcp' ? h('textarea', { class: 'mono', placeholder: '{ "type": "service_account", …', spellcheck: 'false' }) : h('input', { type: 'password', autocomplete: 'off' }));

function hostingModal(base, meta, providers, connections, done) {
  const env = pick(meta.envs.map((e) => [e.slug, e.name]), (meta.envs[meta.envs.length - 1] || {}).slug), svc = pick([['', 'Shared variables only'], ...meta.services.map((s) => [s.name, s.name])]);
  const who = pick([...connections.map((c) => ['c:' + c.id, `${c.name}, connected by ${c.token_by}`]), ...providers.map((p) => [p.id, p.name])], connections.length ? 'c:' + connections[0].id : 'vercel');
  const box = h('div'), auto = h('input', { type: 'checkbox', checked: true }), deploy = h('input', { type: 'checkbox', checked: true }), prefix = h('input', { class: 'mono', placeholder: 'optional' }), hook = h('input', { type: 'password', autocomplete: 'off', placeholder: 'https://…' });
  let pv, conn, get;
  const guess = { target: () => ({ main: 'production', production: 'production', stage: 'preview', staging: 'preview' }[env.value] || 'development'), context: () => ({ main: 'production', production: 'production', stage: 'deploy-preview', staging: 'deploy-preview' }[env.value] || 'dev') };
  const inputs = (fields, into) => fields.map((f) => { const i = f.options ? pick(f.options, guess[f.key] ? guess[f.key]() : f.options[0]) : h('input', { class: 'mono', placeholder: f.example || '', autocomplete: 'off', spellcheck: 'false' }); into[f.key] = i; return field(f.label + (f.optional ? ' (optional)' : ''), i, f.help); });
  const draw = () => {
    const place = {}, account = {}; conn = connections.find((c) => 'c:' + c.id === who.value); pv = providers.find((p) => p.id === (conn ? conn.provider : who.value));
    const tok = secretInput(pv), read = (o) => Object.fromEntries(Object.entries(o).map(([k, i]) => [k, i.value]));
    get = () => ({ provider: pv.id, connection: conn ? conn.id : '', token: conn ? '' : tok.value, account: read(account), place: read(place) });
    deploy.checked = pv.deploy === 'api' || pv.deploy === 'self';
    const hookField = pv.deploy === 'hook' ? field('Deploy hook', hook, 'Create one in the project’s settings at ' + pv.name + ', under Git. It starts a deployment without any other rights.') : null;
    const showHook = () => { if (hookField) hookField.hidden = !deploy.checked; }; deploy.onchange = showHook; showHook();
    box.replaceChildren(...(conn ? [] : [...inputs(pv.account, account), field(pv.token, tok, [pv.token_help + ' ', pv.token_url ? h('a', { href: pv.token_url, target: '_blank', rel: 'noopener noreferrer' }, 'Where to create it') : null])]), ...inputs(pv.place, place),
      h('p', { class: 'muted small' }, pv.applies), ...(pv.deploy ? [check('Deploy again after a change, so that the app gets it', deploy), hookField] : []).filter(Boolean));
    if (place.target || place.context) env.onchange = () => { for (const k of ['target', 'context']) if (place[k]) place[k].value = guess[k](); };
  };
  who.onchange = draw; draw();
  modal('Send variables to a provider', h('div', null, h('div', { class: 'two' }, field('Environment', env), field('Service', svc)), field('Send to', who), box, check('Send again whenever a variable changes', auto), h('details', null, h('summary', null, 'More'), field('Put this in front of every name', prefix))),
    (close) => [h('button', { type: 'button', onclick: close }, 'Cancel'), btn('Check and send', async () => {
      await api('POST', base + '/hosting', { ...get(), env: env.value, service: svc.value, prefix: prefix.value, auto: auto.checked, deploy: !!pv.deploy && deploy.checked, hook: deploy.checked ? hook.value : '' }); close(); toast('Connected. Look below for what was sent.'); done();
    }, 'primary')], true);
}
