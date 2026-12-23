# envx

![Three Renaissance scholars crowded around a glowing laptop, with the words One .env for everyone](docs/cover.jpg)

[![Stars](https://img.shields.io/github/stars/brittytino/envx?label=stars&color=ff0000)](https://github.com/brittytino/envx/stargazers) [![Forks](https://img.shields.io/github/forks/brittytino/envx?label=forks&color=ff0000)](https://github.com/brittytino/envx/forks) [![Release](https://img.shields.io/github/v/release/brittytino/envx?color=ff0000)](https://github.com/brittytino/envx/releases) [![Tests](https://github.com/brittytino/envx/actions/workflows/ci.yml/badge.svg)](https://github.com/brittytino/envx/actions/workflows/ci.yml) [![License: MIT](https://img.shields.io/badge/license-MIT-0d0806)](LICENSE)

**[Website](https://envx.tinobritty.in)** · **[Documentation](https://envx.tinobritty.in/docs)** · **[Getting started](docs/GETTING-STARTED.md)** · [Deploy on AWS](docs/DEPLOY-AWS.md) · [For admins](docs/ADMIN.md) · [GitHub](docs/GITHUB.md) · [Hosting providers](docs/HOSTING.md) · [Claude](docs/CLAUDE-CONNECTOR.md) · [Commands](docs/CLI.md)

**One .env for everyone: your team, your servers and your builds. Free, open source, one small program you host yourself.**

No more pasting `.env` files into chat. A new teammate runs three commands and has the exact same environment as everyone else.

```bash
git clone your-repo && cd your-repo
envx login
envx run -- npm run dev        # variables are injected; nothing is written to disk
```

## Why envx

- **One static binary (~15 MB)** — server, CLI and web UI together. Embedded SQLite, no database to run.
- **dev → stage → main.** Every project starts with the three environments your branches already follow. `envx promote dev stage` moves new variables forward, and `main` is for admins only.
- **Personal or team.** Every account gets a personal workspace for hobby projects; create organizations for teams, with roles and invites.
- **Monorepo-native.** One repo → many services. Shared variables apply everywhere; each service overrides what it needs. `cd apps/api && envx run -- …` picks the right service automatically.
- **Private repos just work.** Secrets never live in git. The only file you commit is `.envx.json` (server, org, project, service paths — no secrets). Your code stays with you: only the optional commit check sends lines, and only to your own server.
- **Safe by default.** AES-256-GCM encryption, per-environment access (developers can't read main), version history with rollback, audit log, scoped read-only tokens for CI.
- **GitHub-native.** Sign in with GitHub, `envx login` with one click, and sync variables into **GitHub Actions secrets** (repos or environments, private repos included) — see [docs/GITHUB.md](docs/GITHUB.md).
- **Straight to where your app runs.** envx updates Vercel, Netlify, Render, Railway, Fly.io, Heroku, Cloudflare Workers, AWS Parameter Store and Google Secret Manager whenever a variable changes — see [docs/HOSTING.md](docs/HOSTING.md).
- **Works with Claude.** Ask it what is missing in main, or let it create a new secret. It sees names, not values, unless you allow it — see [docs/CLAUDE-CONNECTOR.md](docs/CLAUDE-CONNECTOR.md).
- **Safe changes.** Turn on approval for main: any member can propose a change, and an admin says yes. Get Slack/Discord/webhook notifications, and roll back any variable.
- **`${REFERENCES}`** between variables: `DATABASE_URL=postgres://${DB_USER}@${DB_HOST}/app`. Write `$${X}` for a literal `${X}`.
- **Nothing forgotten.** Say which variables the code needs. envx warns before you run, and holds a deployment while one is missing. `envx check -e main` also finds names that the code reads and nobody added.
- **"Our provider was hacked."** One click lists everything envx sent there, and shows what you have replaced so far.
- **Leaks stopped early.** `envx scan --hook` checks every commit for your *real* secret values; `envx scan --history` checks the past.
- **Careful with AI tools.** When Claude Code, Cursor and others run `envx run`, secrets in the output are replaced by their names. `envx scan --ai` finds keys in the settings of such tools.
- **Coolify, Dokploy, External Secrets.** Anything that reads from HashiCorp Vault can read from envx — see [docs/HOSTING.md](docs/HOSTING.md#coolify-dokploy-and-kubernetes).
- **Your own values in dev.** Point `DATABASE_URL` at your laptop with `envx personal set`, without changing it for anybody else.
- **Accounts done properly.** Two-factor sign-in with recovery codes, device list, password reset by e-mail.
- **Mobile friendly.** The web UI is an installable PWA — check or fix a variable from your phone.
- **Free. Forever.** MIT licensed. No billing, no telemetry, no feature paywall.

## For organizations

Things that usually sit behind an enterprise plan. Here they are part of the one free version. Guide: **[docs/ADMIN.md](docs/ADMIN.md)**.

![The start page of an organization: what needs you, quick actions and all projects](docs/home.png)

![The overview: how often variables were read, and what needs attention first](docs/console.png)

| | |
|---|---|
| **Overview** | Who and what reads your variables, and a short list of what to fix first |
| **People** | Bulk invites, groups, guests, projects limited to a few people, "who can open what" |
| **Temporary access** | Ask for main for a few hours, with a reason. It ends by itself |
| **Leaving** | Remove somebody, and get the list of values they knew and you should replace |
| **Rules** | Two-factor for all, single sign-on only, allowed networks, a second person for main, tokens that expire |
| **Single sign-on** | OpenID Connect: Okta, Entra ID, Google Workspace, Keycloak… with groups |
| **CI without tokens** | GitHub Actions and GitLab prove who they are. Nothing to store or leak |
| **Records** | Searchable log with a tamper check, live stream to your log system, access reviews, evidence ZIP for auditors |
| **Breaches** | A provider was hacked: what did it have, and what is replaced |
| **Mistakes** | 30-day trash, and restoring an environment to any moment |
| **Operations** | Checked daily backups, restore, key rotation, Prometheus metrics, readiness check |

Not there: SAML, SCIM, custom roles, dynamic secrets, several servers sharing one database.

## Quick start (server)

**AWS, from your browser.** Open [CloudShell](https://console.aws.amazon.com/cloudshell/home) in the AWS console and paste:
```bash
curl -fsSL https://raw.githubusercontent.com/brittytino/envx/main/install/aws.sh | sh
```
It asks for a domain, shows the cost, creates one separate stack and prints your private setup link. Details: [docs/DEPLOY-AWS.md](docs/DEPLOY-AWS.md).

**Any server with Docker.** HTTPS included:
```bash
curl -fsSL https://raw.githubusercontent.com/brittytino/envx/main/install/server.sh | sh -s -- env.example.com
```
Leave the domain out to try it on your own computer at `http://localhost:8080`. For both, run the same command again to update.

**Docker Compose:** `docker compose up -d`

**Binary**
```bash
./envx server                   # data in ./data  (ENVX_DATA_DIR)
```

The first account becomes the administrator. Everyone else joins by invite. What comes next (domain, e-mail, GitHub sign-in, roles, invitations), step by step: **[docs/GETTING-STARTED.md](docs/GETTING-STARTED.md)**.

### It is yours

Everything you need is in this repository. A server you run doesn't depend on us: no account, no license key, no telemetry, and nothing to unlock. Use it for yourself, your company or your clients.

Want to change it? Fork it. When you publish a release in your fork, the same workflow puts the downloads and the Docker image (`ghcr.io/YOU/envx`) under your name. Make that package public once, then start it with `ENVX_IMAGE=ghcr.io/YOU/envx:latest` in front of `sh` for `server.sh`, or as `ImageUri` in the AWS stack.

## Quick start (your repo)

Install the command (macOS, Linux):
```bash
curl -fsSL https://raw.githubusercontent.com/brittytino/envx/main/install/cli.sh | sh
```
Windows, in PowerShell:
```powershell
irm https://raw.githubusercontent.com/brittytino/envx/main/install/cli.ps1 | iex
```
Both check the download's checksum. Or take a file from [Releases](https://github.com/brittytino/envx/releases).

```bash
envx login                          # opens your browser, one click, once per machine
envx init --create --scan           # creates the project; finds every .env* (even in sub-folders) and uploads it
git add .envx.json && git commit    # safe: no secrets inside
envx run -- npm run dev
```

### Everyday commands

| Command | What it does |
|---|---|
| `envx run [-e env] [-s service] -- cmd` | Run `cmd` with variables injected (exit code & signals pass through) |
| `envx pull [-o file] [--all]` | Write `.env` (`--all`: one per service folder in a monorepo) |
| `envx push [file] [--replace]` | Upload a `.env` (unchanged keys don't create new versions) |
| `envx set KEY=VAL …` / `envx set KEY` | Set variables (the second form prompts, keeping values out of shell history) |
| `envx unset KEY …` · `envx get KEY` · `envx ls [--reveal]` | Delete / read / list |
| `envx promote dev stage [KEY…]` | Move variables forward. Without keys it adds only what is missing; `--changed` includes different values |
| `envx run -e auto -- …` | Pick the environment by git branch: `main` → main, `stage` → stage, anything else → dev |
| `envx diff dev main` | Which keys are missing or different between environments |
| `envx services add api apps/api` | Register a monorepo service |
| `envx token create --name ci -e main -s api` | Read-only token for CI / servers |
| `envx invite teammate@co.com --role member` | Invite link for an organization |
| `envx check [-e main]` | Is everything there that the code needs? (exit code 1 if not) |
| `envx require KEY --in main` | Say that the code needs a variable |
| `envx example [--format ts]` | Write `.env.example`, or TypeScript types, with names and no values |
| `envx scan [--history \| --hook \| --ai]` | Find real secret values in this repo, stop them at the commit, or find them in AI tools' settings |
| `envx changes [show \| approve \| reject <id>]` | Review changes to environments that need approval |
| `envx login` | Sign in: your browser opens, you say yes. Over SSH it shows a short code instead |
| `envx github connect \| add \| sync \| status` | Sync variables to GitHub Actions secrets |
| `envx personal set KEY=VAL` | Your own value in dev, for you alone |
| `envx access request -e main --reason …` | Ask for a locked environment for a while |
| `envx trust add github acme/shop -e main` | Let CI in without a stored token |
| `envx doctor` | Find out why something doesn't work |

Every command with its flags: [docs/CLI.md](docs/CLI.md), or `envx help <command>`.

Defaults: environment `dev` (override with `-e`, `ENVX_ENV` or `"environment"` in `.envx.json`). Production writes ask for confirmation in a terminal.

### Monorepo layout

```
my-repo/
├── .envx.json            ← committed, no secrets
├── apps/api/             ← service "api"
├── apps/web/             ← service "web"
└── services/worker/      ← service "worker"
```
```json
{
  "server": "https://env.example.com",
  "org": "acme",
  "project": "shop",
  "services": { "api": "apps/api", "web": "apps/web", "worker": "services/worker" }
}
```
`DATABASE_URL` defined once as **shared** is available to all three; `PORT` is set per service. The service whose path contains your current directory is used, or force one with `-s`.

### GitHub: login & Actions secrets

```bash
envx login                               # approve in the browser (password, GitHub or single sign-on)
envx github connect acme/shop            # fine-grained token with "Secrets: read & write" on that one repo
envx github add -e main -s api --prefix API_    # api's main variables → repo secrets API_*
envx github sync                         # or leave auto-sync on: every change is pushed within seconds
```
envx only ever updates or deletes secrets it created itself. Full guide: [docs/GITHUB.md](docs/GITHUB.md).

### CI (GitHub Actions example)

**Without a stored token (best):** allow the repository once with `envx trust add github acme/shop -e main --ref main`, give the job `permissions: { id-token: write, contents: read }`, and leave `token` out below. [More](docs/ADMIN.md#ci-without-a-stored-token).

**With a token:** `envx token create --name github-actions -e main`, saved as the repository secret `ENVX_TOKEN`.

```yaml
- uses: actions/checkout@v5
- uses: brittytino/envx@v0.5.0      # installs the CLI, exports the variables, masks them in logs
  with:
    server: https://env.example.com
    token: ${{ secrets.ENVX_TOKEN }}
    env: auto                       # main branch → main, stage branch → stage, anything else → dev
    service: api
- run: ./deploy.sh
```
Name a release, as here, so that nothing changes under your feet. Leave out `env` to only install the CLI and use `envx run -- …` yourself.

Works for private repositories — the token is the only credential, and it can be limited to one environment and one service.

## Access model

| Role | Can |
|---|---|
| **guest** | open only the projects they were added to |
| **viewer** | read environments whose *read* role allows it |
| **member** | + create projects/services, write allowed environments |
| **admin** | + manage environments, tokens, members, see the audit log |
| **owner** | + manage owners |

Each environment has a minimum *read* role and *write* role. Defaults: `dev` readable by everyone / writable by members, `stage` members, `main` **admins only**. Tokens are read-only and scoped. Groups, limited projects and temporary access are explained in [docs/ADMIN.md](docs/ADMIN.md).

## Security

- Values are encrypted with **AES-256-GCM** using a per-project key; project keys are wrapped by a master key (`ENVX_MASTER_KEY`, or an auto-generated `master.key` beside the database). Ciphertext is bound to its project/environment/service/key.
- Passwords: **argon2id**. Tokens: 256-bit random, only SHA-256 hashes stored, shown once.
- Cookies are `HttpOnly` + `SameSite=Strict`, CSRF header required, strict CSP, login rate limiting.
- Every read-for-pull, write, rollback, token and membership change is in the audit log. Values are never logged.
- **Be aware:** this is server-side encryption — the server must be able to decrypt in order to hand values to your team and CI. Protect the host and the master key. Run behind HTTPS. Back up the data volume *and* the master key. See [docs/PLAN.md](docs/PLAN.md#5-security-model).

## Configuration

| Variable | Default | |
|---|---|---|
| `ENVX_ADDR` | `:8080` | listen address |
| `ENVX_DATA_DIR` | `./data` | database + (default) master key location |
| `ENVX_MASTER_KEY` | auto | base64 32 bytes — generate with `envx keygen` |
| `ENVX_PUBLIC_URL` | – | public https URL; enables `Secure` cookies and correct invite links |
| `ENVX_SIGNUP` | `invite` | `invite` (admins invite people) or `open` |
| `ENVX_GITHUB_CLIENT_ID` / `ENVX_GITHUB_CLIENT_SECRET` | – | enables **Continue with GitHub**; easier to set in the web app under **Server** ([setup](docs/GITHUB.md)) |
| `ENVX_GITHUB_URL` / `ENVX_GITHUB_API` | github.com | for GitHub Enterprise Server |
| `ENVX_SETUP_CODE` | – | must be entered to create the first account; set it on public servers |
| `ENVX_SMTP_URL` / `ENVX_SMTP_FROM` | – | `smtp://user:pass@host:587` or `smtps://…:465`; invite e-mails and password reset (also needs `ENVX_PUBLIC_URL`); easier to set in the web app under **Server** |
| `ENVX_APP_HOSTS` | – | websites, next to claude.ai, that people may connect to envx as an AI app |
| `ENVX_OIDC_ISSUER` / `_CLIENT_ID` / `_CLIENT_SECRET` | – | single sign-on; easier to set in the web app under **Server** |
| `ENVX_BACKUP_DIR` | off (`/data/backups` in Docker) | a checked copy of the database here every `ENVX_BACKUP_HOURS` (24), the last `ENVX_BACKUP_KEEP` (7) are kept |
| `ENVX_METRICS_TOKEN` | – | turns on `/metrics` for Prometheus |
| `ENVX_LOG_REQUESTS` | off | `1` writes a line per request |
| `ENVX_ALLOW_PRIVATE_WEBHOOKS` | off | `1` allows webhooks to `http://` and private addresses |
| `ENVX_TRUST_PROXY` | off | set `1` only behind a reverse proxy you control (trusts `X-Forwarded-For`) |

On the server itself: `envx admin help`. For example `reset-password <email>`, `backup <file>` (safe while running), `verify`, `restore`, `rotate-key`, `test-email <address>`.

CLI: `ENVX_SERVER`, `ENVX_TOKEN`, `ENVX_PROJECT` (`org/project`), `ENVX_ENV`, `ENVX_SERVICE`.

## Check what you download

Releases from v0.5.0 on carry a signed proof that GitHub built them from this repository:

```bash
gh attestation verify envx-linux-amd64 --repo brittytino/envx
gh attestation verify oci://ghcr.io/brittytino/envx:v0.5.0 --repo brittytino/envx
```

Found a security problem? [SECURITY.md](SECURITY.md).

## Contribute

```bash
make run         # build and start on :8080
make test        # vet and all tests
```

[CONTRIBUTING.md](CONTRIBUTING.md) explains the folders and how to send a change. [How it is built](https://envx.tinobritty.in/docs/how-it-is-built) explains the parts. What changed is in the [changelog](CHANGELOG.md), and what is planned in the [plan](docs/PLAN.md#7-roadmap). Questions and ideas are welcome in [Discussions](https://github.com/brittytino/envx/discussions).

## License

MIT — see [LICENSE](LICENSE).
