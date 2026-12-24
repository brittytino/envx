'use strict';
/* Signing in, your own account, and approving a terminal. */

function authCard(title, sub, fields, submitLabel, onSubmit, footer, extra) {
  const err = h('div', { class: 'err', role: 'alert' });
  const form = h('form', { onsubmit: async (e) => {
    e.preventDefault(); err.textContent = '';
    const b = form.querySelector('button[type=submit]'); b.disabled = true;
    try { await onSubmit(); } catch (x) { err.replaceChildren(icon(x.net ? 'plug' : 'warn'), h('span', null, x.message)); } finally { b.disabled = false; }
  } }, fields, err, h('button', { class: 'primary full', type: 'submit' }, submitLabel));
  return h('div', { class: 'first' }, h('div', { class: 'art', 'aria-hidden': 'true' }, h('img', { src: 'art.webp', alt: '' }), h('p', null, 'One .env for everyone')), h('main', { class: 'desk' }, themeButton(), h('span', { class: 'mark' }, 'env/x'),
    h('h1', null, title), h('p', { class: 'muted' }, sub), extra || null, form, h('p', { class: 'small muted' }, footer), h('p', { class: 'small muted ask-help' }, 'Questions? ', outLink(DOCS, null, 'Read the guides'), ' · envx is ', outLink(REPO, null, 'open source'))));
}
// The other ways to sign in, above the form.
function otherWays(invite) {
  const start = (kind) => () => { const i = typeof invite === 'function' ? invite() : invite; location.href = `/api/auth/${kind}/start` + (i ? '?invite=' + enc(i) : ''); };
  const ways = [S.cfg.sso ? h('button', { type: 'button', class: 'full', onclick: start('sso') }, 'Continue with ' + S.cfg.sso.name) : null, S.cfg.github ? h('button', { type: 'button', class: 'full', onclick: start('github') }, icon('github'), 'Continue with GitHub') : null].filter(Boolean);
  return ways.length ? h('div', { class: 'stack ways' }, ways, h('div', { class: 'muted small' }, 'or use your e-mail')) : null;
}
async function signedIn() {
  await loadMe(); const next = sessionStorage.getItem('envx.next'); sessionStorage.removeItem('envx.next'); go(next || '/'); if (location.hash === '#' + (next || '/')) route();
}

async function pageLogin(query) {
  if (query.get('otp')) return pageOTP(query.get('otp'));
  let gh = null, late = '';
  if (query.get('connect')) try { gh = await api('GET', '/auth/connect'); } catch (e) { if (e.net || e.status > 499) throw e; late = 'That took too long. Press Continue with GitHub again.'; }
  const email = h('input', { type: 'email', autocomplete: 'username', required: true }), pass = h('input', { type: 'password', autocomplete: 'current-password', required: true });
  const otp = h('input', { class: 'mono', autocomplete: 'one-time-code', placeholder: '123456 or a recovery code' });
  const otpBox = h('div', { hidden: true }, field('Two-factor code', otp));
  const wrong = late || sentence(query.get('error')), flash = wrong ? h('div', { class: 'err', role: 'alert' }, icon('warn'), h('span', null, wrong)) : null;
  // GitHub sent somebody whom envx doesn't know by that account yet. One sign-in with the password connects the two.
  if (gh) {
    if (gh.email) email.value = gh.email;
    if (gh.invite) sessionStorage.setItem('envx.next', '/join/' + gh.invite);
    mount(authCard('Connect your GitHub', 'You do this only once.', h('div', null, field('E-mail of your envx account', email), field('Password', pass), otpBox), 'Sign in and connect', async () => {
      let r; try { r = await api('POST', '/auth/login', { email: email.value, password: pass.value, otp: otp.value, connect: true }); } catch (e) { if (e.otp) { otpBox.hidden = false; otp.focus(); } throw e; }
      if (r.connected) toast('GitHub is connected. Next time one click is enough.'); else if (r.connect_error) toast(sentence(r.connect_error), true);
      await signedIn();
    }, h('span', null, S.cfg.email ? [linkTo('/forgot', 'Forgot password?'), ' · '] : null, linkTo('/login', 'Sign in without GitHub')),
    h('div', { class: 'linking' }, h('div', { class: 'pair', 'aria-hidden': 'true' }, h('span', { class: 'dot' }, icon('github')), h('i'), h('span', { class: 'dot' }, icon('link')), h('i'), h('span', { class: 'mark' }, 'env/x')),
      h('p', null, h('b', null, gh.login), ' on GitHub isn’t connected to an envx account yet. Sign in below, and next time GitHub is enough.'),
      gh.invited ? h('p', { class: 'small' }, icon('mail'), h('span', null, `You have an invitation to ${gh.invited}. New to envx? Open the link in that invitation first.`)) : S.cfg.signup === 'open' ? null : h('p', { class: 'muted small' }, icon('mail'), h('span', null, 'No envx account yet? Ask an admin of your team for an invitation.')))));
    return (gh.email ? pass : email).focus();
  }
  mount(authCard('Sign in', 'Welcome back.', h('div', null, field('E-mail', email), field('Password', pass), otpBox), 'Sign in', async () => {
    try { await api('POST', '/auth/login', { email: email.value, password: pass.value, otp: otp.value }); } catch (e) { if (e.otp) { otpBox.hidden = false; otp.focus(); } throw e; }
    await signedIn();
  }, h('span', null, S.cfg.email ? [linkTo('/forgot', 'Forgot password?'), ' · '] : null, S.cfg.signup === 'open' ? ['No account? ', linkTo('/signup', 'Create one')] : 'Accounts are created by invitation.'), h('div', null, flash, otherWays(null))));
}
// The second step after GitHub or single sign-on, for accounts with two-factor.
function pageOTP(ticket) {
  const code = h('input', { class: 'mono', autocomplete: 'one-time-code', required: true, placeholder: '123456 or a recovery code' });
  mount(authCard('One more step', 'Enter the code from your authenticator app.', field('Two-factor code', code), 'Sign in', async () => { await api('POST', '/auth/otp', { ticket, code: code.value }); await signedIn(); }, linkTo('/login', 'Start again')));
  code.focus();
}
function pageForgot() {
  const email = h('input', { type: 'email', autocomplete: 'username', required: true });
  mount(authCard('Reset password', 'We will e-mail you a link.', field('E-mail', email), 'Send link', async () => {
    await api('POST', '/auth/forgot', { email: email.value });
    mount(outside(scene('sent', 'Check your inbox', 'If that address has an account, a reset link is on its way. It works for one hour. Look in the spam folder too.', linkBtn('/login', 'Back to sign in'), { big: true })));
  }, linkTo('/login', 'Back to sign in')));
}
function pageReset(token) {
  const pass = h('input', { type: 'password', autocomplete: 'new-password', required: true, minlength: 10, placeholder: 'At least 10 characters' });
  mount(authCard('Choose a new password', 'This signs you out on every device.', field('New password', pass), 'Save password', async () => {
    await api('POST', '/auth/reset', { token, password: pass.value }); S.me = null; toast('Password changed. Sign in with it now.'); go('/login');
  }, linkTo('/login', 'Back to sign in')));
}

async function pageSignup(inviteToken, query) {
  let invite = null;
  if (inviteToken) { try { invite = await api('GET', '/invites/' + enc(inviteToken)); } catch (e) { return e.net || e.status > 499 ? Promise.reject(e) : mount(outside(scene('torn', 'This invite doesn’t work', `${e.message}. Ask the person who invited you for a new one.`, linkBtn('/login', 'Go to sign in'), { big: true, tone: 'red' }))); } }
  if (invite && S.me) { // already signed in: just accept
    if (S.me.user.email.toLowerCase() !== invite.email.toLowerCase()) return mount(layout(null, scene('person', 'This invite is for somebody else', `It was sent to ${invite.email}, and you are signed in as ${S.me.user.email}.`, [btn('Sign in as ' + invite.email, () => signOut('/join/' + inviteToken), 'primary'), goHome()], { big: true })));
    try { const r = await api('POST', '/invites/' + enc(inviteToken) + '/accept'); await loadMe(); toast('You joined ' + invite.org); return go('/o/' + r.org); } catch (e) { return mount(layout(null, problem(e))); }
  }
  if (invite && invite.has_account) {
    sessionStorage.setItem('envx.next', '/join/' + inviteToken);
    return mount(outside(scene('invite', 'Join ' + invite.org, h('p', null, 'You already have an account for ', h('b', null, invite.email), '. Sign in to accept.'), linkBtn('/login', 'Sign in', null, 'primary'), { big: true })));
  }
  const first = S.cfg.first_run;
  if (!invite && !first && S.cfg.signup !== 'open') return go('/login');
  const name = h('input', { autocomplete: 'name' }), email = h('input', { type: 'email', autocomplete: 'username', required: true, value: invite ? invite.email : '', readOnly: !!invite });
  const pass = h('input', { type: 'password', autocomplete: 'new-password', required: true, minlength: 10, placeholder: 'At least 10 characters' });
  const code = first && S.cfg.setup_code ? h('input', { class: 'mono', required: true, autocomplete: 'off', value: (query && query.get('code')) || '' }) : null;
  mount(authCard(first ? 'Set up envx' : invite ? 'Join ' + invite.org : 'Create account', first ? 'The first account becomes the administrator of this server.' : invite ? `You were invited as ${invite.role}.` : 'Free and open source.',
    h('div', null, code ? field('Setup code', code, 'It is in the link that the installer printed.') : null, field('Name', name), field('E-mail', email), field('Password', pass)), 'Create account', async () => {
      await api('POST', '/auth/signup', { name: name.value, email: email.value, password: pass.value, invite: code ? code.value.trim() : inviteToken || '' }); S.cfg.first_run = false; await signedIn();
    }, h('span', null, 'Already have an account? ', linkTo('/login', 'Sign in')), otherWays(() => (code ? code.value.trim() : inviteToken))));
}

// ---------- approve a terminal login (envx login) ----------
// ?login= comes from the link that the terminal opened on this computer: one click. Otherwise people type the code.
async function pageCliApprove(query) {
  const code = (query.get('code') || '').toUpperCase(), login = query.get('login') || '';
  const show = (art, title, body, actions, tone) => mount(layout(null, scene(art, title, body, actions, { big: true, tone })));
  const done = () => show('done', 'You’re signed in', 'Your terminal is ready. You can close this page.', linkBtn('/', 'Open envx', 'home'));
  if (query.get('done')) return done();
  if (!code && !login) {
    const c = h('input', { class: 'mono code', placeholder: 'ABCD-1234', autocomplete: 'off', autocapitalize: 'characters', maxlength: 9 });
    return show('terminal', 'Sign in a terminal', [h('p', null, 'Type the code that your terminal shows.'), h('form', { onsubmit: (e) => { e.preventDefault(); go('/cli?code=' + enc(c.value.trim())); } }, field('Code', c), h('button', { type: 'submit', class: 'primary' }, 'Continue'))]);
  }
  let d; try { d = await api('GET', '/auth/cli/info?' + (login ? 'login=' + enc(login) : 'code=' + enc(code))); } catch (e) {
    if (e.net || e.status > 499) throw e;
    return login ? show('wait', 'This link has run out', [h('p', null, 'It works once, for ten minutes. Run this again in your terminal:'), command('envx login')], linkBtn('/', 'Open envx', 'home'), 'red')
      : show('wait', 'That code doesn’t work', e.message + '. Codes work for a few minutes.', linkBtn('/cli', 'Type another code', null, 'primary'), 'red');
  }
  const approve = async () => {
    let r; try { r = await api('POST', '/auth/cli/approve', login ? { login } : { user_code: code }); } catch (e) { if (e.why !== 'session_old') throw e; return show('door', 'Please sign in once more', 'A terminal stays signed in for a long time, so envx wants to be sure it is you. You come back here right after.', btn('Sign in again', () => signOut(location.hash), 'primary')); }
    if (r.next) location.href = r.next; else done(); // the terminal answers on this computer and sends the browser back here
  };
  show('terminal', 'Sign in this terminal?', [h('p', null, 'It gets the same access as you, ', h('b', null, S.me.user.email), login ? '. Only go on if you just ran envx login yourself.' : '. Only go on if you started this yourself and your terminal shows the same code.'), login ? null : h('pre', { class: 'code' }, code),
    h('dl', { class: 'facts' }, h('div', null, h('dt', null, 'Computer'), h('dd', null, d.device)), h('div', null, h('dt', null, 'Address'), h('dd', null, d.ip, d.ip === d.your_ip ? h('span', { class: 'muted small block' }, 'the same as yours') : h('span', { class: 'warned small' }, icon('warn'), `not yours (${d.your_ip})`))), h('div', null, h('dt', null, 'Started'), h('dd', null, when(d.started))))],
    [btn('Yes, sign it in', approve, 'primary'), h('a', { class: 'btn', href: '#/' }, 'No, cancel')]);
}

// ---------- your account ----------
const fileHead = () => `Server:   ${location.origin}\nAccount:  ${S.me.user.email}\nSaved:    ${new Date().toLocaleString()}\n`;
const keyFile = (r) => `envx two-factor setup key\n\n${fileHead()}Key:      ${r.secret}\nLink:     ${r.uri}\n\nTo use it, choose "enter a setup key" in your authenticator app (time-based, 6 digits).\nKeep this file secret: whoever has it can make your codes. Setting two-factor up again makes it worthless.\n`;
function recoveryCodes(codes) {
  const text = codes.join('\n');
  modal('Save your recovery codes', h('div', null, withPicture('key', 'If you lose your phone, each of these lets you in once. Keep them somewhere else than your phone. They are not shown again.'), h('pre', { class: 'mono codes' }, text)),
    (close) => [btn('Copy', () => copy(text), '', 'copy'), btn('Download', () => saveFile('envx-recovery-codes.txt', `envx recovery codes\n\n${fileHead()}\n${text}\n\nEach code signs you in once when you don't have your phone. New codes: Your account, Two-factor.\n`), '', 'down'), h('button', { type: 'button', class: 'primary', onclick: close }, 'I saved them')]);
}
function twoFactor() {
  const box = h('div'), code = () => h('input', { class: 'mono', autocomplete: 'one-time-code', placeholder: '123456' });
  const draw = () => {
    if (S.me.two_factor) {
      const c = code();
      const again = code();
      return box.replaceChildren(h('p', null, h('span', { class: 'yes' }, icon('check')), ' It is on. When you sign in with your password, envx asks for a code.'),
        h('details', null, h('summary', null, 'Get new recovery codes'), h('p', { class: 'muted' }, 'For when you lost them or used most of them. The old ones stop working.'), field('A current code from your app', again), btn('Get new codes', async () => { const x = await api('POST', '/me/2fa/codes', { code: again.value }); draw(); recoveryCodes(x.recovery_codes); }, '', 'key')), h('details', null, h('summary', null, 'Turn it off'), field('A current code, or a recovery code', c), btn('Turn off', async () => { await api('POST', '/me/2fa/disable', { code: c.value }); S.me.two_factor = false; toast('Two-factor is off'); draw(); }, 'danger')));
    }
    box.replaceChildren(h('p', null, 'A code from an app on your phone, next to your password. Even a stolen password doesn’t open your account then.'), btn('Set it up', async () => {
      const r = await api('POST', '/me/2fa/setup'), c = code();
      box.replaceChildren(h('p', null, '1. Scan this with your authenticator app, or ', h('a', { href: r.uri }, 'open the app'), ' if you are on your phone.'), qrCode(r.uri, 'QR code for your authenticator app'), h('details', null, h('summary', null, 'Type the key by hand'), command(r.secret.match(/.{1,4}/g).join(' '))),
        h('div', { class: 'keep' }, btn('Download the setup key', () => saveFile('envx-two-factor-key.txt', keyFile(r)), 'sm', 'down'), h('p', { class: 'muted small' }, 'With it you can set up a new phone. Whoever has this file can make your codes, so keep it in a password manager, not in your downloads.')), field('2. Type the code it shows', c), btn('Turn on', async () => {
        const x = await api('POST', '/me/2fa/enable', { code: c.value }); await loadMe(); draw();
        recoveryCodes(x.recovery_codes);
      }, 'primary')); c.focus();
    }, 'primary'));
  };
  draw(); return box;
}
function themeChoice() {
  const box = h('div', { class: 'seg', role: 'group', 'aria-label': 'Appearance' }, Object.entries(THEMES).map(([k, t]) => h('button', { type: 'button', 'data-t': k, onclick: () => { theme(k); mark(); document.querySelectorAll('.theme').forEach((x) => x.draw()); } }, t)));
  const mark = () => box.querySelectorAll('button').forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.t === theme().choice)));
  box.draw = mark; box.classList.add('theme-choice'); mark(); return box;
}
async function pageAccount(query) {
  const cur = h('input', { type: 'password', autocomplete: 'current-password' }), nw = h('input', { type: 'password', autocomplete: 'new-password', placeholder: 'At least 10 characters' });
  const ids = await api('GET', '/me/identities'), again = stay(() => pageAccount()), has = (p) => ids.identities.some((i) => i.provider === p), ssoIn = ids.identities.some((i) => i.provider !== 'github');
  const link = (kind) => async () => { location.href = (await api('POST', '/me/identities/' + kind)).url; };
  const devices = h('div'), drawDevices = async () => {
    const { sessions } = await api('GET', '/me/sessions');
    devices.replaceChildren(table(['Device', 'Signed in with', 'Last used', ''], sessions.map((s) => [h('div', { class: 'who' }, h('span', { class: 'dot' }, icon(s.kind === 'cli' ? 'terminal' : 'monitor')), h('div', null, h('b', null, s.kind === 'cli' ? 'Terminal' : 'Browser'), s.current ? [' ', pill('this one', 'gray')] : null, h('div', { class: 'muted small wrapany' }, s.name))), s.method || '—', h('div', null, when(s.last_used || s.created_at), s.ip ? h('div', { class: 'muted small' }, s.ip) : null), s.current ? '' : btn('Sign out', async () => { await api('DELETE', '/me/sessions/' + s.id); drawDevices(); }, 'sm danger')])));
  };
  const twofa = section('Two-factor', null, null, twoFactor());
  mount(layout(null, h('div', { class: 'head' }, avatar(S.me.user.name || S.me.user.email, 'badge'), h('div', { class: 'grow' }, h('h1', null, S.me.user.name || 'Account'), h('p', { class: 'muted' }, S.me.user.email)), h('div', { class: 'row' }, btn('Sign out', () => signOut(), '', 'exit'))),
    section('Appearance', 'Only on this device.', null, themeChoice()),
    twofa,
    ids.identities.length || ids.github || S.cfg.sso ? section('Other ways to sign in', null, null, table(['Account', 'Connected', ''], ids.identities.map((i) => [h('div', null, h('b', null, i.name), h('div', { class: 'muted small' }, i.login)), when(i.created_at), btn('Disconnect', async () => { await api('DELETE', '/me/identities/' + enc(i.provider)); again(); }, 'sm danger')]), ['link', 'None yet. You use your password.']),
      h('div', { class: 'row', style: 'margin-top:1rem' }, ids.github && !has('github') ? btn('Connect GitHub', link('github'), '', 'github') : null, S.cfg.sso && !ssoIn ? btn('Connect ' + S.cfg.sso.name, link('sso')) : null)) : null,
    section(ids.has_password ? 'Password' : 'Set a password', ids.has_password ? null : 'You sign in with another account. A password is a second way in.', null, h('form', { class: 'narrowform', onsubmit: async (e) => { e.preventDefault(); try { await api('POST', '/me/password', { current: cur.value, new: nw.value }); toast('Saved. Your other devices are signed out.'); again(); } catch (x) { fail(x); } } },
      h('input', { type: 'email', autocomplete: 'username', value: S.me.user.email, hidden: true }), ids.has_password ? field('Current password', cur) : null, field('New password', nw), h('button', { type: 'submit' }, 'Save password'))),
    section('Signed-in devices', null, null, devices),
    claudeSection(),
    section('Terminal', 'Install the envx command, run this, and approve it in your browser.', null, command(`envx login --server ${location.origin}`), h('p', { class: 'small' }, linkTo('/cli', 'Type a code by hand')))));
  drawDevices().catch(fail);
  if (query && query.get('go') === '2fa') twofa.scrollIntoView({ block: 'center' });
}
