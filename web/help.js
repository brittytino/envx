'use strict';
/* Help: where the guides are, how to report something, and the quiet reminder about two-factor. */

const DOCS = 'https://envx.tinobritty.in/docs/', REPO = 'https://github.com/brittytino/envx';
// A link that leaves envx. The other site doesn't learn where people came from.
const outLink = (url, cls, ...kids) => h('a', { href: url, class: cls || null, target: '_blank', rel: 'noopener noreferrer' }, ...kids);
const guideLink = (page, text) => outLink(DOCS + page, 'howto', text || 'How it works', icon('out'));

function pageHelp() {
  const card = (ic, title, text, url) => outLink(url, 'card helpcard', h('span', { class: 'dot' }, icon(ic)), h('b', null, title), h('span', { class: 'muted' }, text), h('span', { class: 'go' }, icon('out')));
  const admin = S.me.orgs.some((o) => !o.personal && isOrgAdmin(o.slug));
  mount(layout(null, pageHead('help', 'Help', 'Guides, answers, and the people behind envx.'),
    scene('lens', 'Every question has a guide', 'Short pages with pictures, from the first variable to running envx for a whole company.', [outLink(DOCS, 'btn primary', icon('book'), 'Read the guides'), btn('Search in envx', openSearch, '', 'search')]),
    h('h2', { class: 'gap' }, 'Often needed'),
    h('div', { class: 'helps' },
      card('terminal', 'For developers', 'Install the command and start your app.', DOCS + 'developers'), card('layers', 'Dev, stage, main', 'Which values go where, and how to promote them.', DOCS + 'environments'),
      card('history', 'Undo a mistake', 'Bring back an old value or a deleted project.', DOCS + 'undo'), admin ? card('people', 'People and access', 'Invite the team and decide who sees what.', DOCS + 'people') : card('git', 'Monorepos', 'Several apps in one repository.', DOCS + 'monorepos')),
    h('h2', { class: 'gap' }, 'envx is open source'), h('p', { class: 'muted lead' }, 'It is free, and everybody can read, change and improve it. Found a problem, or missing something? Tell us, or build it yourself and send it in.'),
    h('div', { class: 'helps' },
      card('bug', 'Report a problem', 'Say what you did and what happened. Never paste a secret.', REPO + '/issues/new?template=bug.yml'), card('bulb', 'Suggest a feature', 'Tell us what would make your day easier.', REPO + '/issues/new?template=idea.yml'),
      card('github', 'Contribute', 'Fix it or build it. The guide shows how to start.', REPO + '/blob/main/CONTRIBUTING.md'), card('star', 'The code', 'Read it, run your own copy, or leave a star.', REPO)),
    h('p', { class: 'muted small gap' }, `This server runs envx ${S.cfg.version}. Lost access to a project? An admin of your organization can help faster than we can.`)));
}

// ---------- the reminder ----------
// Two-factor protects the whole team, but nagging doesn't. It shows on the start page only. "Not now" hides it for
// two weeks, then for a month, then for three.
const REST_DAYS = [14, 30, 90];
function twoFactorNudge() {
  if (S.me.two_factor || S.me.session?.method === 'sso') return null;
  const key = 'envx.2fa.' + S.me.user.id; let rest = {}; try { rest = JSON.parse(localStorage.getItem(key)) || {}; } catch { /* show it */ }
  if (rest.until > Date.now()) return null;
  const card = h('aside', { class: 'nudge', 'aria-label': 'Two-factor' }, h('span', { class: 'dot' }, icon('shield')),
    h('div', { class: 'grow' }, h('b', null, 'Add a second step to your account'), h('span', { class: 'muted' }, 'One minute with an authenticator app. After that, a stolen password alone doesn’t open it.')),
    h('div', { class: 'row' }, linkBtn('/account?go=2fa', 'Set it up', null, 'primary sm'), h('button', { type: 'button', class: 'ghost sm', onclick: () => {
      const n = rest.n || 0; localStorage.setItem(key, JSON.stringify({ n: n + 1, until: Date.now() + REST_DAYS[Math.min(n, REST_DAYS.length - 1)] * 86400000 })); card.remove();
    } }, 'Not now')));
  return card;
}

// Saves text as a file, without sending it anywhere.
function saveFile(name, text) {
  const url = URL.createObjectURL(new Blob([text], { type: 'text/plain' })), a = h('a', { href: url, download: name });
  document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(url), 10000);
}
