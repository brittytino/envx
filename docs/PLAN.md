# envx — Plan

> Working name: **envx**. The binary name lives in one place (`internal/brand`), so renaming is a one-line change.

## 1. What we're building

A **free, open-source, self-hosted environment-variable manager** that is small enough to run on a 512 MB box and simple enough that a new developer is productive in one command.

One idea: **the whole team (and CI) reads the same environment from one place, so nobody ever pastes a `.env` file into chat again.**

### Goals
- Free for everyone. No billing, no licence keys, no feature paywall, no telemetry.
- **One static binary** (server + CLI + web UI). Embedded SQLite. Zero runtime dependencies. `docker run` or `./envx server` and you're live.
- Works for **personal hobby projects** (auto-created personal workspace) and **organizations** (members, roles).
- **Monorepos**: one repo → many services, each with its own variables, plus project-wide shared variables that services inherit.
- **Private repos work out of the box**: secrets are never stored in git, only a tiny non-secret `.envx.json` is committed, and the server never needs access to your code.
- **Mobile-friendly** web UI (installable PWA).
- **AWS-hostable in total isolation**: its own stack, own VPC, own volume. Deleting the stack removes everything and touches nothing else.

### Non-goals (v1)
Dynamic secrets, PKI, SSH certs, secret rotation engines, Kubernetes operator, SAML, billing. (Some are listed in the roadmap as later, optional work.)

## 2. Concepts

```
Organization  (or your auto-created Personal workspace)
 └── Project               e.g. "shop"        ← usually one git repo
      ├── Environments     dev → stage → main (customizable)
      ├── Services         api (apps/api) · web (apps/web) · worker (services/worker)   ← monorepo
      └── Variables        scoped to (environment × service), or (environment × shared)
```

**Resolution rule:** `service value = shared value, overridden by service value`. Define `DATABASE_URL` once as shared; override `PORT` per service.

**Roles (org level):** owner > admin > member > viewer.
**Per-environment access:** each environment has `read` and `write` minimum roles. Default: *dev* readable by viewers/writable by members; *stage* members; *main* admins only. Developers get what they need and no more.

**Machine access:** service tokens, read-only, scoped to a project and optionally one environment and/or one service. This is what CI and servers use.

## 3. Developer experience (the part that decides adoption)

```bash
envx login                       # once per machine
envx init --create               # in repo root → writes .envx.json (safe to commit)
envx init --scan                 # monorepo: finds every .env* in subfolders → creates services + uploads
envx run -- npm run dev          # injects variables, nothing written to disk
envx pull                        # writes .env for the service you're standing in
envx pull --all                  # monorepo: writes .env into every service folder
envx push .env                   # upload (unchanged keys don't create new versions)
envx diff dev main # who is missing what
```

`.envx.json` (committed, contains **no secrets**):

```json
{
  "server": "https://env.example.com",
  "org": "acme",
  "project": "shop",
  "environment": "dev",
  "services": { "api": "apps/api", "web": "apps/web", "worker": "services/worker" }
}
```

`envx` walks up to find this file, then picks the service whose path matches your current directory. `cd apps/api && envx run -- npm start` just works.

New teammate: `git clone` → `envx login` → `envx run -- npm run dev`. Done.

## 4. Architecture

| Piece | Choice | Why |
|---|---|---|
| Language | Go | Single static binary, tiny image (~15 MB), trivial cross-compile for the CLI |
| Storage | SQLite (WAL) via pure-Go driver | No DB server to run, no CGO, back-up = copy a file |
| Web UI | Vanilla JS, no build step, embedded in the binary | Fast on phones, no toolchain, no supply-chain bloat |
| Auth | Email + argon2id password; opaque tokens (hashed in DB); invites | No third-party dependency; GitHub login is a later add-on |
| Transport | HTTPS via reverse proxy (Caddy in the AWS template) | Automatic certificates |

Layout:
```
main.go                    entrypoint (server | CLI)
internal/vault             AES-256-GCM envelope encryption
internal/db                SQLite open + migrations
internal/server            HTTP API + embedded UI hosting
internal/cli               command-line client
internal/dotenv            .env parse / format (shared)
web/                       index.html, app.js, style.css, PWA manifest
deploy/aws/                CloudFormation (isolated stack) + docs
```

## 5. Security model

- **Encryption at rest:** every value is sealed with AES-256-GCM using a per-project data key (DEK). DEKs are wrapped by a master key (`ENVX_MASTER_KEY`, or an auto-generated `master.key` file in the data dir). The ciphertext is bound (AAD) to `project|env|service|key`, so rows can't be swapped around.
- **On AWS** the master key is generated into **Secrets Manager** and injected at boot, so a stolen disk or snapshot does not contain the key.
- **Passwords:** argon2id. **Tokens:** random 256-bit, stored as SHA-256 only, shown once.
- **Sessions:** `HttpOnly`, `SameSite=Strict`, `Secure` behind HTTPS; CSRF header required for cookie-authenticated writes; strict CSP.
- **Audit log:** every read-for-pull, change, rollback, token and membership event: who, what, when, from where. Values are never logged.
- **History:** every change is versioned; roll back any key.
- Login rate limiting. Request size limits.
- Honest limit: this is server-side encryption (the server can decrypt, so it can sync to CI and hand out values). Zero-knowledge/E2EE is not in v1.

## 6. AWS deployment (isolated by construction)

`deploy/aws/envx.yaml` is one CloudFormation stack that creates **only its own resources**: a dedicated VPC + public subnet, a security group (80/443 only), one small ARM EC2 instance (t4g.nano/micro), a separate encrypted EBS data volume (`DeletionPolicy: Snapshot`), an Elastic IP, a Secrets Manager secret (master key), and a least-privilege instance role that can read only this stack's own settings. Everything is tagged. No shared VPC, no existing IAM roles, no existing buckets. `delete-stack` removes it all.

Cost: roughly the price of a t4g.micro plus 8 GB EBS (single-digit USD per month), no load balancer, no NAT gateway, no RDS.

## 7. Roadmap

**Phase 1 — Core (this build)**
Server, SQLite, encryption, auth, orgs/roles/invites, projects/services/environments, variables with history + rollback, service tokens, audit log, drift matrix, full CLI, monorepo support, web UI (mobile-first PWA), Dockerfile, AWS stack, docs, CI.

**Phase 2 — GitHub & CI**
- ✅ GitHub OAuth login (optional), `envx login` with one click in the browser
- ✅ Sync variables → GitHub Actions secrets (repo or environment, prefix, auto-sync) via sealed box; private repos work through a fine-grained token
- ✅ GitHub Action (`uses: brittytino/envx`): installs the CLI, exports masked variables to the job
- GitHub App instead of a personal token (no per-user token to rotate)
- ✅ Email (SMTP) for invites and password reset

**Phase 3 — Quality of life**
- ✅ `${VAR}` references between variables
- ✅ Change approvals for protected environments
- ✅ Secret scanning (`envx scan` to detect leaked values in the repo / git history)
- ✅ Webhooks (Slack, Discord, signed generic) on change
- ✅ TOTP 2FA with recovery codes, device list
- Passkeys (WebAuthn)
- Backups to S3 (Litestream-style) as an option in the AWS stack

**Phase 4 — Organizations (v0.3)** — guide in [ADMIN.md](ADMIN.md)
- ✅ Console: use, what needs attention, people, groups, guests, limited projects, who can open what
- ✅ Organization rules, temporary and emergency access, access reviews, evidence export
- ✅ Single sign-on (OpenID Connect) with groups; CI without stored tokens (GitHub, GitLab, others)
- ✅ Sealed activity log, live log stream, alerts
- ✅ Trash, restoring to a moment, personal values, values to replace after somebody leaves
- ✅ Server administration, checked backups, restore, key rotation, metrics, readiness
- SAML, SCIM, custom roles

**Phase 5 — Reach (v0.4)**
- ✅ Automatic sync to Vercel, Netlify, Render, Railway, Fly.io, Heroku, Cloudflare Workers, AWS Parameter Store, Google Secret Manager
- ✅ Claude connector (MCP) with sign-in, scopes and an organization rule
- ✅ E-mail and GitHub sign-in set up in the web app, with a guide after the first start
- Docker/Compose helper, Kubernetes External-Secrets provider
- Optional end-to-end-encrypted "vault mode"

## 8. Decisions made

| Question | Decision |
|---|---|
| Hosting / billing | AWS self-host only. No payments. Free forever. |
| Licence | MIT (permissive, simplest for adoption). One-file change if you prefer Apache-2.0/AGPL. |
| Database | SQLite embedded (Postgres can be added later if multi-node is ever needed) |
| Encryption | Server-side envelope encryption, master key outside the data volume on AWS |
| Signup | First user becomes the instance admin; afterwards **invite-only** by default (`ENVX_SIGNUP=open` to allow open registration) |
