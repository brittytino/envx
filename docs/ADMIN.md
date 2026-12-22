# Running envx for an organization

New server? Start with [GETTING-STARTED.md](GETTING-STARTED.md).

Everything here is in the **Console** of your organization in the web app. Admins and owners see it. All of it is free.

## The first hour

1. **Invite people** (Console → People → Invite). Paste up to 100 addresses at once. Without e-mail set up you get links to send yourself.
2. **Set the rules** (Console → Rules). Good ones to start with: *Everybody needs two-factor*, *Main always needs a second person*, *Tokens must expire*.
3. **Make a second owner**, so that nobody is locked out when one of you is away.
4. **Add an alert** (Console → Integrations) to a Slack or Discord channel.
5. **Look at the overview.** "What needs you" lists what is worth fixing, most urgent first, with a link to the place where you fix it.

## Who can do what

| Role | Can |
|---|---|
| **guest** | open only the projects they were added to |
| **viewer** | read environments that are open to everybody (dev) |
| **member** | also change dev and stage, create projects, propose changes to main |
| **admin** | also main, people, groups, rules, tokens, the activity log |
| **owner** | also other owners, and deleting the organization |

- **Groups** give a team access to a project at once. With single sign-on they can fill themselves from your provider's groups.
- **A project can be limited** to the people and groups that were added to it (project → Settings → Who can open it).
- **Each environment** has its own rule for reading and for changing.
- **Temporary access:** somebody asks for a locked environment, says why, and gets it for a few hours. It ends by itself. *Emergency access* (off until an owner turns it on) works without waiting, and tells every admin.
- **Who can open what** shows the real result of all this for each person, and downloads as CSV.

## When somebody leaves

Console → People → the person → **Remove**. They are signed out everywhere at once. envx then asks two things:

- **Their tokens:** stop them, or take them over so that nothing breaks.
- **What they know:** envx lists the values they have seen or typed in that haven't changed since, and puts them on *Values to replace*. A value leaves that list when you save a new one.

## Rules

| Rule | What it does |
|---|---|
| Everybody needs two-factor | People without it can't open the organization until they set it up |
| Only through single sign-on | Shown when SSO is on. Owners with two-factor can still get in, in case the provider is down |
| Sign in again | How long a browser or a terminal stays signed in |
| Only from these networks | For people, tokens and CI. envx refuses a list that would lock you out |
| Only invite these e-mail domains | |
| Main always needs a second person | In every project. The second person can be required to be independent of the author |
| Tokens must expire | The longest a new token may last |
| Remind about old values | Shows up in *Values to replace* |
| Forget replaced values | Deletes old versions after a while. Only an owner can shorten it |
| Claude and other AI apps | Each person decides, names only, or not at all. [More](CLAUDE-CONNECTOR.md) |
| Keep changes / keep reads | How long the activity log goes back |

## Records

- **Activity:** who did what, when, and from where. Search it, or download it as CSV or JSON lines. Values are never in it.
- **The seal:** every event is chained to the one before with a key the database doesn't contain. *Check the seal* finds events that somebody edited, removed or added in the database.
- **Log stream:** sends every event to Splunk, Datadog, Elastic or your own address. If the other side is down, envx waits and sends the rest later.
- **Access reviews:** go through everybody's access, keep or remove each, and finish. Nobody can approve their own access if there is another admin.
- **Evidence:** one ZIP with people, access, tokens, approvals, rules, reviews and the log for a period, for SOC 2 or ISO 27001 work. envx itself is **not certified** for either.

## Hosting providers

Project → Settings → *Hosting providers* sends variables to Vercel, AWS and seven others after every change. *Console → Integrations* lists all of them, their state, and whose token each one uses. [More](HOSTING.md)

## When a provider is hacked

**Console → Breaches → Start a list.** Choose the provider, and envx lists every variable it sent there and didn't delete there again, also from connections, projects and variables that you removed since. For another service, such as Stripe, it finds variables by words in their name or note.

1. Skip what is no secret.
2. For each of the others: make a new key at the provider, save it in envx, then switch the old one off at the provider.
3. The bar shows how far you are. A variable counts as replaced only when its value is a different one, so putting the old one back doesn't.

envx only knows what it sent itself. Values that somebody typed in there by hand are not on the list, and neither are connections you removed before v0.5.0. Where the organization hides names, admins see only a number for environments they can't open.

## What the code needs

On **Compare**, click a variable to say where it is required, what kind of value it is and what it is for. Everybody who can change an environment can say what it needs. For main that is usually an admin, because a missing variable holds its deployments. What a variable is for, its kind and its example can be filled in by any member. envx then warns on the page and in `envx run`, and [holds a deployment](HOSTING.md#deployments-wait-for-required-variables) while something is missing. In CI, `envx check -e main` fails the job instead.

## Mistakes

- **Trash:** deleted projects, environments and services can be restored for 30 days.
- **Go back in time:** project → History → restore an environment to how it was at a moment. You see what would change first.
- **One variable:** every version is kept, and can be restored.

## CI without a stored token

GitHub Actions and GitLab can prove which repository a job belongs to. Allow yours under project → Settings → *CI without a token*, or:

```bash
envx trust add github acme/shop -e main --ref main
```

```yaml
permissions:
  id-token: write
  contents: read
steps:
  - uses: actions/checkout@v5
  - uses: brittytino/envx@v0.5.0
    with:
      server: https://env.example.com
      env: main
```

The job gets a token that lasts 15 minutes and reads only what you allowed. Always name a branch for main: otherwise everybody who can push a branch can read it.

Set `ENVX_PUBLIC_URL` on the server for this. Without it, a job has to use the same server address the admin used when allowing the repository.

On GitLab, ask for an ID token whose audience is your envx address:

```yaml
deploy:
  id_tokens:
    ENVX_OIDC_TOKEN: { aud: https://env.example.com }
  variables: { ENVX_SERVER: https://env.example.com }
  script:
    - envx run -e main -- ./deploy.sh
```

An identity token works once. A job that calls envx several times starts with `export ENVX_TOKEN=$(envx ci-token -e main)`.

## Single sign-on

**Server → Single sign-on** (for the server's administrator). It works with every provider that speaks OpenID Connect: Okta, Entra ID, Google Workspace, Keycloak, Auth0 and others.

1. Create a *web application* at your provider, with the redirect address that envx shows.
2. Copy the issuer address, client ID and secret into envx, and press *Test the address*.
3. Name the e-mail domains that may come in, the organization new people join, and their role.

Not supported: SAML and SCIM. People who leave at the provider can't sign in through it any more, but remove them in envx as well: a terminal or browser that is already signed in stays so until your *Sign in again* rule ends it.

## Looking after the server

E-mail, GitHub sign-in and single sign-on are set up in the web app under **Server**. What is set in the server's environment variables wins, and is shown there but can't be changed.

The first account is the server's administrator, and can add others under **Server → Accounts**. They manage accounts, settings and backups. They never see an organization's variables unless they are a member of it.

| | |
|---|---|
| `GET /healthz` | the process is there |
| `GET /readyz` | it can work: database, key and disk are fine. Use this for load balancers |
| `GET /metrics` | for Prometheus, with `Authorization: Bearer <ENVX_METRICS_TOKEN>` |

**Backups.** Set `ENVX_BACKUP_DIR` (the Docker image has it on, in `/data/backups`). envx makes a copy every day, checks that it opens with the key, and keeps the last seven. If one fails, the server's administrators get an e-mail. Copy that folder to another machine too, and **keep the master key somewhere else**: without it, a backup is useless.

**In Docker, the database, the backups and the key are in one volume.** If that volume is lost, everything is lost. Set this up on the first day:

```bash
# the key: once, into your password manager
docker compose cp envx:/data/master.key ./master.key   # save it there, then delete this copy
# the database: every night, to another machine
docker compose exec -T envx /envx admin backup - > envx-$(date +%F).db
```

```bash
envx admin status                 # is everything all right
envx admin backup copy.db         # safe while the server runs
envx admin verify copy.db         # does this backup open with my key
envx admin restore copy.db        # server stopped; what was there is kept beside it
envx admin rotate-key             # a new master key; server stopped
envx admin reset-2fa ana@acme.com
envx admin set-owner acme ana@acme.com --unlock     # nobody can get in any more
```

A project's own encryption key can be replaced while everybody works: project → Settings → Encryption key.
