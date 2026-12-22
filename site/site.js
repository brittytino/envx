'use strict';
const $ = (id) => document.getElementById(id);
const el = (tag, text, cls) => { const e = document.createElement(tag); if (text != null) e.textContent = text; if (cls) e.className = cls; return e; };

// ---- hero: one save reaches everybody
{
  const who = [['Maya, on a Mac', 'envx run -- npm run dev'], ['Sam, on Windows', 'envx run -- pnpm dev'], ['API server', 'envx run -- node api.js'], ['GitHub Actions', 'secret updated by envx']];
  const cards = who.map(([name, cmd]) => {
    const c = el('div', null, 'term'); const v = el('code');
    c.append(el('b', name), el('code', (name.startsWith('GitHub') ? '' : '$ ') + cmd), v); $('terms').append(c);
    return { c, v };
  });
  const show = (x, val) => { x.v.textContent = 'STRIPE_KEY=' + val; };
  let version = 7, timers = [];
  cards.forEach((x) => show(x, $('val').value));
  $('edit').addEventListener('submit', (e) => {
    e.preventDefault();
    const val = $('val').value.trim(); if (!val) return;
    timers.forEach(clearTimeout); timers = [];
    $('log').textContent = `You set version ${++version}. Everyone has it the next time they start.`;
    const still = matchMedia('(prefers-reduced-motion:reduce)').matches;
    cards.forEach((x, i) => { x.c.classList.remove('hit'); timers.push(setTimeout(() => { show(x, val); x.c.classList.add('hit'); }, still ? 0 : 250 + i * 220)); });
  });
}

// ---- monorepo
{
  const shared = { DB_HOST: 'db.internal', LOG_LEVEL: 'info', REDIS_URL: 'redis://cache:6379' };
  const dirs = [
    ['shop/', '', {}],
    ['apps/web', 'web', { PORT: '3000' }],
    ['apps/api', 'api', { PORT: '4000', LOG_LEVEL: 'debug' }],
    ['services/worker', 'worker', { QUEUE: 'emails' }],
  ];
  const pick = (i) => {
    const [dir, svc, own] = dirs[i];
    [...$('tree').children].forEach((b, n) => b.setAttribute('aria-pressed', n === i));
    $('cmd').textContent = `$ cd ${i ? 'shop/' + dir : 'shop'}\n$ envx ls --reveal`;
    const all = { ...shared, ...own };
    $('vars').replaceChildren(...Object.keys(all).sort().map((k) => {
      const tr = el('tr', null, k in own ? 'own' : '');
      tr.append(el('td', k), el('td', all[k]), el('td', k in own ? svc : 'shared')); return tr;
    }));
  };
  dirs.forEach(([dir], i) => { const b = el('button', dir, i ? 'in' : ''); b.type = 'button'; b.onclick = () => pick(i); $('tree').append(b); });
  pick(2);
}

// ---- get started
{
  const repo = 'https://github.com/brittytino/envx', here = 'https://brittytino.github.io/envx';
  const sets = {
    server: [
      ['Docker', 'docker run -d --name envx -p 8080:8080 -v envx-data:/data ghcr.io/brittytino/envx:latest', 'Open http://localhost:8080. The first account becomes the administrator.'],
      ['AWS', `git clone ${repo}\ncd envx\naws cloudformation deploy --stack-name envx --template-file deploy/aws/envx.yaml --capabilities CAPABILITY_IAM --parameter-overrides DomainName=env.example.com`, 'Creates its own network, HTTPS and daily backups. Read the AWS guide first.'],
    ],
    cli: [
      ['macOS / Linux', `curl -fsSL ${here}/install.sh | sh`, 'Checks the download before installing it. No admin rights needed.'],
      ['Windows', `irm ${here}/install.ps1 | iex`, 'Paste into PowerShell. No admin rights needed.'],
      /*npm-off ['npm', 'npm install -D @brittytino/envx', 'Everyone on the project gets the same version.'], npm-off*/
    ],
  };
  for (const box of document.querySelectorAll('[data-tabs]')) {
    const id = box.dataset.tabs;
    const pick = (i) => {
      [...box.children].forEach((b, n) => b.setAttribute('aria-pressed', n === i));
      $('c-' + id).textContent = sets[id][i][1]; $('n-' + id).textContent = sets[id][i][2];
    };
    sets[id].forEach(([name], i) => { const b = el('button', name); b.type = 'button'; b.onclick = () => pick(i); box.append(b); });
    pick(id === 'cli' && /Windows/.test(navigator.userAgent) ? 1 : 0);
  }
  for (const b of document.querySelectorAll('.copy')) b.onclick = async () => {
    try { await navigator.clipboard.writeText($(b.dataset.for).textContent); b.textContent = 'Copied'; }
    catch { getSelection().selectAllChildren($(b.dataset.for)); b.textContent = 'Press Ctrl+C'; }
    setTimeout(() => { b.textContent = 'Copy'; }, 1800);
  };
}
