# GitHub integration

envx has two independent GitHub features. Both are optional.

1. **Sign in with GitHub** — people log in with their GitHub account instead of a password.
2. **Actions secret sync** — keep a repository's GitHub Actions secrets in sync with an envx environment.

Neither feature gives envx access to your source code.

---

## 1. Sign in with GitHub

### Set up (2 minutes)

1. GitHub → **Settings → Developer settings → OAuth Apps → New OAuth App**
   (for an organization: the organization's *Settings → Developer settings*).
2. **Homepage URL:** your envx URL, e.g. `https://env.example.com`
   **Authorization callback URL:** `https://env.example.com/api/auth/github/callback`
3. Generate a client secret. Paste it with the client ID under **Server → GitHub sign-in**. That page also shows the two addresses above, ready to copy, and checks the secret before saving.

   Or start envx with these, which then win over the web app:

   ```bash
   ENVX_PUBLIC_URL=https://env.example.com
   ENVX_GITHUB_CLIENT_ID=…
   ENVX_GITHUB_CLIENT_SECRET=…
   ```
   On AWS, see [AWS stack](#aws-stack).

A **Continue with GitHub** button appears on the sign-in page. envx asks GitHub only for `read:user user:email` — it can read your profile and verified email addresses, nothing else.

GitHub Enterprise Server: also set `ENVX_GITHUB_URL=https://ghe.example.com` and `ENVX_GITHUB_API=https://ghe.example.com/api/v3`.

### Rules (so it can't be abused)

| Situation | What happens |
|---|---|
| GitHub account already linked | Logged in. |
| A GitHub email matches an existing envx account that isn't linked | Refused. Sign in with the password first, then connect GitHub under **Account**. This way nobody takes over an account through an address. |
| New person, server is `invite` mode (default) | Must come through an **invite link** whose email is one of their verified GitHub emails. |
| New person, server is `open` mode | Account is created. |
| Very first user on a fresh server | Becomes the administrator. |

If the account has two-factor in envx, its code is asked after GitHub as well. Accounts made through GitHub have no password. To use the CLI, run `envx login`.

### `envx login`

Works for everyone, with a password, GitHub or single sign-on:

```
$ envx login
Signing in to https://env.example.com

Your browser opens. Say yes there, and you are signed in.
```

The answer goes straight back to the computer the browser runs on. So if somebody sends you *their* sign-in link and you say yes, they get nothing.

Over SSH there is no browser. envx then shows a short code, which you type at `https://env.example.com/#/cli` on any computer or phone. Only type a code that your own terminal shows.

If you signed in to the web app more than 15 minutes ago, it asks you to sign in once more, because a terminal stays signed in for a long time.

---

## 2. Sync to GitHub Actions secrets

Define variables once in envx; envx writes them into your repository's Actions secrets, encrypted with the repository's public key (libsodium sealed box) — the same way the `gh` CLI does.

### Connect a repository

Create a **fine-grained personal access token** (GitHub → Settings → Developer settings → Fine-grained tokens):

- **Repository access:** only the one repository.
- **Permissions:** `Secrets: Read and write`. Add `Administration: Read and write` **only** if you want to sync into GitHub *environments* (envx has to create the environment if it doesn't exist; skip this by creating the environment yourself first).

Then either use the web UI (**Project → Settings → GitHub Actions secrets**) or the CLI:

```bash
envx github connect acme/shop            # prompts for the token (hidden)
envx github add -e main -s api     # api service, main env → repository secrets
envx github add -e main --environment production --prefix APP_   # → "production" GitHub environment, names prefixed
envx github sync                         # push now
envx github status
```

The token is stored **encrypted** (with the project's key) and is never returned by the API.

### What gets synced

A *target* maps **(envx environment × service)** → **(repository secrets | a GitHub environment)**:

- The values are the **resolved** ones: shared variables with the service's overrides applied — exactly what `envx run` would inject.
- **Monorepo:** create one target per service. Because repository secrets are one flat namespace, give each service a **prefix** (`API_`, `WEB_`) or sync each into its own GitHub environment.
- **Auto-sync** (on by default): any change to variables — from the web UI, CLI or a rollback — syncs the affected targets a few seconds later. Bursts of edits are batched.
- Names GitHub doesn't accept (anything starting with `GITHUB_`, invalid characters) are **skipped** and reported.

### Safety guarantees

- envx **only ever deletes secrets it created itself**. Anything else in the repository's secrets is never touched, even if the name looks similar.
- If a sync fails midway, envx remembers what it already wrote so a later run can still clean up.
- Removing a target asks whether to also delete the secrets it created in GitHub.
- Disconnecting leaves existing GitHub secrets in place.
- Every sync is in the audit log. Values are never logged.

### Using them in a workflow

```yaml
jobs:
  deploy:
    runs-on: ubuntu-latest
    environment: production        # only if you synced to a GitHub environment
    steps:
      - uses: actions/checkout@v4
      - run: ./deploy.sh
        env:
          DATABASE_URL: ${{ secrets.DATABASE_URL }}
```
**Better, if you can change the workflow:** skip the sync and let the job prove who it is. Nothing is stored in GitHub at all. See [CI without a stored token](ADMIN.md#ci-without-a-stored-token).

---

## AWS stack

Use the stack output `GitHubCallbackUrl` as the OAuth app's callback URL, then follow
[Optional settings](DEPLOY-AWS.md#optional-settings-github-login-e-mail). Secret sync needs no setup.
