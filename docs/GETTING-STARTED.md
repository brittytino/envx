# From an empty server to a working team

This works the same on AWS, Google Cloud, Azure, DigitalOcean, Hetzner or a machine in your office. You need one small Linux server and a domain. Nobody has to clone this repository.

| | Who | How long |
|---|---|---|
| [1. Start envx](#1-start-envx) | whoever looks after the server | 5 minutes |
| [2. Your domain](#2-your-domain) | the same person | 5 minutes, plus waiting for DNS |
| [3. The first account](#3-the-first-account) | the main admin | 2 minutes |
| [4. E-mail](#4-e-mail) | the main admin | 5 minutes |
| [5. Sign in with GitHub](#5-sign-in-with-github-optional) (optional) | the main admin | 3 minutes |
| [6. Organization, people and roles](#6-organization-people-and-roles) | the main admin | 5 minutes |
| [7. What everybody else does](#7-what-everybody-else-does) | each person | 2 minutes |
| [8. Connect the rest](#8-connect-the-rest) | admins, when you like | |

After step 3, envx itself shows you what is next, under **Server → Getting started**.

## 1. Start envx

**On AWS:** open [CloudShell](https://console.aws.amazon.com/cloudshell/home) and paste the line below. It creates one separate server and touches nothing else in your account. [Details](DEPLOY-AWS.md)

```bash
curl -fsSL https://raw.githubusercontent.com/brittytino/envx/main/install/aws.sh | sh
```

**On any other server:** connect with SSH, [install Docker](https://docs.docker.com/engine/install/), and run this with your own domain:

```bash
curl -fsSL https://raw.githubusercontent.com/brittytino/envx/main/install/server.sh | sudo sh -s -- env.example.com
```

1 CPU and 1 GB of memory are enough. Open ports **80** and **443** in the provider's firewall (Google Cloud: tick *Allow HTTP* and *Allow HTTPS* on the VM. Azure: the network security group). Run one server only: the database is a file on it.

Both print a **private link** at the end. Keep it for step 3.

## 2. Your domain

Where your domain is managed, add an **A record** for `env.example.com` that points to the server's IP address. HTTPS turns on by itself once that works, usually within minutes.

- With Cloudflare, set the record to *DNS only* until HTTPS works.
- Behind your own nginx, Caddy or load balancer: start it like this instead, and point your proxy at `http://127.0.0.1:8080`.

```bash
curl -fsSL https://raw.githubusercontent.com/brittytino/envx/main/install/server.sh | sudo ENVX_PUBLIC_URL=https://env.example.com sh
```

## 3. The first account

Open the private link and create your account with your name, e-mail address and a password. You are now the **server administrator**. The link only works for this first account. Without it, a stranger can't take over a fresh server.

Turn on **two-factor** under *Account* right away.

## 4. E-mail

With e-mail, invitations, password resets and alerts arrive by themselves. Without it envx works too: you copy each invitation link and send it yourself.

**Server → E-mail**, choose a service, fill in what it gave you, press **Send me a test**, then **Save**.

| Service | Free | Good for | What you enter |
|---|---|---|---|
| **Gmail** / Google Workspace | a few hundred a day | trying it out, small teams | your address and an [app password](https://myaccount.google.com/apppasswords) (needs 2-Step Verification) |
| **Brevo** | about 300 a day | most teams | the login and the SMTP key from *SMTP & API* |
| **Resend** | about 100 a day | teams with their own domain | user `resend`, and an API key as the password |
| **Amazon SES** | – (about $0.10 for 1,000) | large organizations, and servers on AWS | SMTP credentials of your region |
| anything with SMTP | | Microsoft 365, Postmark, Mailgun, SendGrid… | server, port, user, password |

envx sends few mails: one per invitation, reset or alert. **A free plan is enough for most teams.** Take a paid plan when you invite hundreds of people in a day, or when you want a delivery guarantee. Limits change, so look at the provider's page.

Mails land in spam? Send from an address of your own domain, and add the SPF and DKIM records that the provider shows you.

## 5. Sign in with GitHub (optional)

Without this, everybody has an e-mail address and a password, and that is fine.

**Server → GitHub sign-in** shows two addresses to copy into a new [OAuth app on GitHub](https://github.com/settings/developers). GitHub gives you a client ID and a secret. Paste them into envx, which checks both before it saves them. After that, the sign-in page has a **Continue with GitHub** button.

- It is free, and envx can't see anybody's code.
- **It lets nobody in by itself.** A new person still needs an invitation to one of their verified GitHub addresses.
- You already have an account with a password? Press **Continue with GitHub** and sign in with your password once. envx connects the two, and from then on GitHub is enough. The GitHub address can be a different one.

For Okta, Entra ID or Google Workspace, use **Server → Single sign-on**. [Details](ADMIN.md#single-sign-on)

## 6. Organization, people and roles

1. **Create the organization** (top left, or in *Getting started*).
2. **People → Invite.** Paste the addresses and choose a role. Everybody gets a mail that says who invited them, to what, and with which role.

| Role | For | Can |
|---|---|---|
| **guest** | contractors | open only the projects you add them to |
| **viewer** | people who only need to run the app | read dev |
| **member** | developers | change dev and stage, propose changes to main |
| **admin** | team leads | change main, manage people, rules and connections |
| **owner** | you and one more person | everything, including other owners |

3. **Create a project** for each git repo, with a service per folder if it is a monorepo. Each starts with dev, stage and main. Paste your `.env` files, or let step 7 find them.

You can change a role at any time under *People*. Rules for everybody, such as two-factor, are under *Rules*. The full guide: [ADMIN.md](ADMIN.md).

## 7. What everybody else does

They open the link in the mail and either choose a password or press *Continue with GitHub*. Then, once per computer:

```bash
curl -fsSL https://raw.githubusercontent.com/brittytino/envx/main/install/cli.sh | sh
envx login --server https://env.example.com     # the browser opens, one click
```

On Windows, in PowerShell: `irm https://raw.githubusercontent.com/brittytino/envx/main/install/cli.ps1 | iex`

And in the repo:

```bash
envx init --create --scan     # only the first person: makes the project from the .env files it finds
envx run -- npm run dev       # everybody
```

Commit the small `.envx.json` it writes. There are no secrets in it, and it saves the others the setup.

## 8. Connect the rest

- **Vercel, Netlify, Render, Railway, Fly.io, Heroku, Cloudflare, AWS, Google Cloud:** envx sends them your variables, and again after every change. [HOSTING.md](HOSTING.md)
- **GitHub Actions:** as secrets, or without any stored token. [GITHUB.md](GITHUB.md)
- **Claude:** ask it what is missing in main. [CLAUDE-CONNECTOR.md](CLAUDE-CONNECTOR.md)
- **Your own servers:** `envx run -e main -- ./start.sh` with a read-only token from *Access tokens*.
- **Slack or Discord:** alerts under *Integrations*.

## Keep it running

- **Update:** run the command from step 1 again.
- **Backups:** made every day in the `envx-data` volume. Copy them to another machine as well, and keep the master key somewhere else. [More](ADMIN.md#looking-after-the-server)
- **Something is wrong:** *Server → Status* says what. In a repo, `envx doctor` does.
