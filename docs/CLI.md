# Commands

This page is made from the program's own help (`envx help <command>`), so it can't disagree with it.
To update it: `ENVX_UPDATE_DOCS=1 go test ./internal/cli -run TestDocs`.

`envx <command> [flags]`. Flags can stand anywhere. Every list takes `--json`. Commands about variables take:

- `--server <url>` the envx server, if not the one you signed in to last
- `-e, --env <name>` environment: dev, stage, main, or auto to choose by git branch (default dev)
- `-s, --service <name>` service of a monorepo, or shared (default: the one whose folder you are in)

Without a terminal (scripts, CI) no command waits for an answer: it goes on where that is safe, or stops and names the flag to add.
Values are shown only by `get`, `export`, `pull --stdout` and with `--reveal`. The exit code is 0 if it worked, 1 if it didn't, 2 if the command was written wrongly.

| Variable | |
|---|---|
| `ENVX_SERVER` | the server |
| `ENVX_TOKEN` | a token instead of a sign-in |
| `ENVX_PROJECT` | `organization/project`, where there is no `.envx.json` |
| `ENVX_ENV`, `ENVX_SERVICE` | the environment and the service |
| `ENVX_OIDC_TOKEN` | the identity token of a CI job, on GitLab and others |
| `ENVX_INSECURE` | `1` allows `http://` to a server in your own private network |

A token or password is only sent to a server you named yourself (`--server`, `ENVX_SERVER`) or signed in to before. If only the repository's `.envx.json` names it, envx asks first, because a pull request can change that file.

## Getting started

### `envx login`

Sign in to a server, once per computer. Opens your browser. Say yes there, and this terminal is signed in. It works with a password, GitHub and single sign-on. Over SSH it shows a short code instead, which you type on any computer or phone. To do without a browser, add --email. Without a terminal, the password is then read from standard input.

- `--web` sign in through the browser; this is the default
- `--email <address>` your email address
- `--password <text>` your password; better leave this out and type it when asked
- `--otp <code>` two-factor code
- `--token <token>` save this token instead of signing in

```bash
envx login --server https://env.example.com
```

### `envx logout`

Sign out on this computer.

```bash
envx logout
```

### `envx whoami`

Who you are, and in which organizations.

- `--json` print JSON for other programs

```bash
envx whoami
```

### `envx init`

Link this folder to a project (writes .envx.json, which is safe to commit). With --scan it finds every .env file, also in sub-folders, creates the services and uploads the values. Files for environments that are closed to you are skipped and named.

- `--org <name>` the organization
- `--project <name>` the project (default: the name of this folder)
- `--repo <url>` the repository's address (default: git's origin)
- `--create` create the project if it doesn't exist
- `--scan` find .env files here and in sub-folders, and upload them
- `-y, --yes` don't ask before uploading

```bash
envx init --create --scan
```

### `envx open`

Open the project in the web app.

- `--print` print the address, don't open it

```bash
envx open -e stage
```

### `envx doctor`

Check the sign-in, the server, .envx.json and your .env files. Shows names, never values. The exit code is 1 if something needs fixing.

- `--json` print JSON for other programs

```bash
envx doctor
```

## Every day

### `envx run -- <command>`

Run a command with the variables, nothing is written to disk. The command keeps its exit code and gets all signals. Variables that change how programs start (PATH, NODE_OPTIONS, BASH_ENV …) are left out unless you add --allow-unsafe: with them, a teammate could run code on your computer. When an AI tool such as Claude Code or Cursor runs it, secrets in the output are replaced by their names. This prevents accidents; it can't stop a program that wants to reveal a value.

- `--mask` hide secrets in what the command prints (automatic when an AI tool runs envx)
- `--no-mask` never hide them
- `--strict` don't start if a required variable is missing
- `--no-override` keep variables that are already set
- `--allow-unsafe` keep variables that change how programs start
- `--no-personal` leave out your own values

```bash
envx run -- npm run dev
```

### `envx pull`

Write the variables to .env, or in another format. Formats: dotenv, json, yaml, shell, github ($GITHUB_ENV), docker (docker run --env-file), k8s (a Secret). dotenv goes to the file .env, everything else to standard output; -o names a file.

- `--format <format>` dotenv, json, yaml, shell, github, docker, k8s
- `-o, --output <file>` write to this file (- for standard output)
- `--allow-unsafe` keep variables that change how programs start (shell and github formats)
- `--no-personal` leave out your own values
- `--name <name>` k8s: name of the Secret (default project-service-environment)
- `--namespace <name>` k8s: its namespace
- `--stdout` print instead of writing a file
- `--all` every service of a monorepo, each into its own folder

```bash
envx pull --format k8s | kubectl apply --server-side -f -
```

### `envx push [file]`

Upload a .env file (default .env). Your own values (envx personal) and unchanged shared variables stay out of it.

- `--replace` delete the variables that are not in the file
- `--reason <text>` why, shown to whoever approves the change
- `-y, --yes` don't ask

```bash
envx push .env.stage -e stage
```

### `envx set KEY[=VALUE] ...`

Set variables. Without =VALUE the value is asked for, or read from standard input, so it doesn't end up in your shell's history.

- `--note <text>` what the variable is for (empty removes it)
- `--rotate <days>` remind the team to replace the value after this many days (0 turns it off)
- `--random` make a random value, for a new password or signing key
- `--reason <text>` why, shown to whoever approves the change
- `-y, --yes` don't ask

```bash
envx set API_KEY --note "Stripe, live mode" --rotate 90
```

### `envx unset KEY ...`

Delete variables.

- `--reason <text>` why, shown to whoever approves the change
- `-y, --yes` don't ask

```bash
envx unset OLD_KEY
```

### `envx get KEY`

Print one value.

- `--no-personal` the team's value, not your own

```bash
envx get DATABASE_URL -e stage
```

### `envx ls`

List the variables (values only with --reveal).

- `--reveal` show the values
- `--due` only variables whose value should be replaced
- `--json` print JSON for other programs

```bash
envx ls -e main --due
```

### `envx meta KEY`

Note what a variable is for and how often to replace it. Without flags it shows both.

- `--note <text>` what the variable is for (empty removes it)
- `--rotate <days>` remind the team to replace the value after this many days (0 turns it off)
- `--json` print JSON for other programs

```bash
envx meta API_KEY --note "Stripe, live mode" --rotate 90
```

### `envx diff <env> <env>`

Names that are missing or different between two environments. If one of them is closed to you, it compares the names only.

- `--json` print JSON for other programs

```bash
envx diff stage main
```

### `envx promote <from> <to> [KEY ...]`

Move variables along dev -> stage -> main. Adds what is missing. Name keys to choose, or use --changed to include different values. With --ask it carries over the names only and asks for each value, so that main doesn't get the keys of stage.

- `--changed` also variables that have a different value there
- `--ask` ask for each new value instead of copying it
- `--reason <text>` why, shown to whoever approves the change
- `-y, --yes` don't ask

```bash
envx promote dev stage
```

### `envx services list`

List the services.

- `--json` print JSON for other programs

```bash
envx services
```

### `envx services add <name> <folder>`

Add a service.

```bash
envx services add api apps/api
```

## Going back

### `envx history KEY`

Earlier versions of a variable.

- `--reveal` show the values
- `--json` print JSON for other programs

```bash
envx history DATABASE_URL
```

### `envx rollback KEY <version>`

Bring back an earlier version. Also restores a deleted variable.

- `-y, --yes` don't ask

```bash
envx rollback DATABASE_URL 3
```

### `envx deleted`

Variables that were deleted and can come back.

- `--json` print JSON for other programs

```bash
envx deleted -e stage
```

### `envx restore [--at <time>]`

Put a whole environment back to how it was. Without --at it lists the moments something changed. Shows the names that would change and asks first. Times: "2 hours ago", 7d, 2026-05-31T14:00:00Z.

- `--at <time>` the moment to go back to
- `--dry-run` only show what would change
- `-y, --yes` don't ask
- `--json` print JSON for other programs

```bash
envx restore --at "2 hours ago" -e stage
```

### `envx trash list`

Deleted projects, environments and services.

- `--org <name>` the organization (default: the one in .envx.json)
- `--json` print JSON for other programs

```bash
envx trash
```

### `envx trash restore <id>`

Bring one back.

- `--org <name>` the organization (default: the one in .envx.json)
- `--name <name>` a new name, if the old one is taken again

```bash
envx trash restore k3v9
```

## Your own values

### `envx personal list`

Your own values. Only you see and use them.

- `--reveal` show the values
- `--json` print JSON for other programs

```bash
envx personal
```

### `envx personal set KEY[=VALUE] ...`

Use your own value instead of the team's.

```bash
envx personal set DATABASE_URL=postgres://localhost/me
```

### `envx personal unset KEY ...`

Use the team's value again.

```bash
envx personal unset DATABASE_URL
```

## Access and approval

### `envx approvals`

Everything that waits for your decision.

- `--org <name>` the organization (default: the one in .envx.json)
- `--json` print JSON for other programs

```bash
envx approvals
```

### `envx access list`

Requests for temporary access.

- `--org <name>` the organization (default: the one in .envx.json)
- `--all` also those that are over
- `--json` print JSON for other programs

```bash
envx access
```

### `envx access request`

Ask for temporary access (default: reading main).

- `--reason <text>` why you need it
- `--hours <number>` for how long (default 8, or what the organization allows)
- `--write` also change variables
- `--emergency` open it now for one hour; every admin is told

```bash
envx access request -e main --reason "debugging the checkout" --hours 4
```

### `envx access approve <id>`

Allow it.

- `--org <name>` the organization (default: the one in .envx.json)

```bash
envx access approve k3v9
```

### `envx access deny <id>`

Refuse it, or take back your own request.

- `--org <name>` the organization (default: the one in .envx.json)

```bash
envx access deny k3v9
```

### `envx access revoke <id>`

End it early.

- `--org <name>` the organization (default: the one in .envx.json)

```bash
envx access revoke k3v9
```

### `envx changes list`

Changes that wait for approval.

- `--all` also those that were decided
- `--json` print JSON for other programs

```bash
envx changes
```

### `envx changes show <id>`

What a change would do (values only with --reveal).

- `--reveal` show the values
- `--json` print JSON for other programs

```bash
envx changes show k3v9
```

### `envx changes approve <id>`

Apply it.

- `--note <text>` a word to the person who asked
- `--force` even if a newer value would be overwritten

```bash
envx changes approve k3v9
```

### `envx changes reject <id>`

Refuse it, or take back your own.

- `--note <text>` a word to the person who asked

```bash
envx changes reject k3v9 --note "use the new key"
```

## CI and servers

### `envx export`

Print the variables (the same as pull --stdout).

- `--format <format>` dotenv, json, yaml, shell, github, docker, k8s
- `-o, --output <file>` write to this file (- for standard output)
- `--allow-unsafe` keep variables that change how programs start (shell and github formats)
- `--no-personal` leave out your own values
- `--name <name>` k8s: name of the Secret (default project-service-environment)
- `--namespace <name>` k8s: its namespace

```bash
eval "$(envx export --format shell)"
```

### `envx token list`

List the project's tokens.

- `--all` every project of the organization
- `--json` print JSON for other programs

```bash
envx token
```

### `envx token create --name <name>`

Create a read-only token, shown once.

- `--name <name>` what it is for
- `--expires <days>` stop working after this many days (default never)
- `--ips <list>` only from these addresses or ranges, separated by commas
- `--expires-days <days>` the same as --expires
- `--json` print JSON for other programs

```bash
envx token create --name deploy -e main -s api --expires 90
```

### `envx token revoke <id or name>`

Stop a token at once.

- `-y, --yes` don't ask

```bash
envx token revoke deploy
```

### `envx trust list`

CI jobs that get in without a stored token.

- `--json` print JSON for other programs

```bash
envx trust
```

### `envx trust add <github|gitlab|custom> <repository>`

Trust a repository's pipelines. They may read what -e and -s name, nothing else. --ref takes a branch (main, release/*), a tag (tag:v*), a GitHub or GitLab environment (env:production), or the words protected and pull_request. Pull requests are only let in by pull_request: give them dev, never main, because their code may come from a stranger.

- `--ref <ref>` only this branch or tag, for example main, tag:v* or pull_request
- `--name <name>` what to call it
- `--issuer <url>` who signs the identity tokens (GitHub or GitLab on your own server, or custom)
- `--json` print JSON for other programs

```bash
envx trust add github acme/shop -e main --ref main
```

### `envx trust remove <id or name>`

Stop trusting it.

```bash
envx trust remove k3v9
```

### `envx ci-token`

Print a 15 minute token for this CI job. For jobs that call envx several times. The project has to trust the repository, see envx trust add.

```bash
export ENVX_TOKEN=$(envx ci-token -e main)
```

### `envx github status`

What is connected and when it was last updated.

- `--json` print JSON for other programs

```bash
envx github
```

### `envx github connect <owner/repo>`

Connect a repository. The GitHub token needs "Secrets: Read and write", and "Administration: write" only for GitHub environments. It is asked for, or taken from ENVX_GITHUB_TOKEN.

- `--token <token>` the GitHub token; better leave this out and paste it when asked

```bash
envx github connect acme/shop
```

### `envx github add`

Send an environment to the repository's secrets.

- `--environment <name>` a GitHub environment instead of the repository's own secrets
- `--prefix <text>` put this before every name
- `--no-auto` only update when told to, not on every change

```bash
envx github add -e main -s api --prefix API_
```

### `envx github remove <id>`

Stop sending one.

- `--purge` also delete the secrets that envx created there

```bash
envx github remove k3v9 --purge
```

### `envx github sync`

Update the secrets now.

- `--no-wait` don't wait for the result

```bash
envx github sync
```

### `envx github disconnect`

Disconnect the repository.

- `--purge` also delete the secrets that envx created there

```bash
envx github disconnect
```

## Organization

### `envx orgs`

Your organizations.

- `--json` print JSON for other programs

```bash
envx orgs
```

### `envx projects`

Projects you can see.

- `--org <name>` the organization (default: the one in .envx.json)
- `--json` print JSON for other programs

```bash
envx projects --org acme
```

### `envx members`

Who is in the organization.

- `--org <name>` the organization (default: the one in .envx.json)
- `--json` print JSON for other programs

```bash
envx members --org acme
```

### `envx invite <email>`

Invite somebody.

- `--org <name>` the organization (default: the one in .envx.json)
- `--role <role>` guest, viewer, member, admin or owner
- `--link` print the link instead of sending an email

```bash
envx invite ana@example.com --role member
```

### `envx audit`

Who did what.

- `--org <name>` the organization (default: the one in .envx.json)
- `--since <time>` from then on: 7d, "2 hours ago", 2026-05-31
- `--until <time>` up to then
- `--action <name>` for example secrets.update, or secrets for all of them
- `--actor <email>` a person, or token:<name>
- `--project <name>` one project
- `--search <text>` in names and details
- `--limit <number>` newest first; 0 for all (default 50)
- `--json` print JSON for other programs

```bash
envx audit --since 7d --action secrets.update
```

### `envx insights`

A short summary of the organization's state.

- `--org <name>` the organization (default: the one in .envx.json)
- `--days <number>` 7, 30 or 90 (default 30)
- `--json` print JSON for other programs

```bash
envx insights --days 30
```

## Checking

### `envx scan`

Find real values that leaked into this git repository. The exit code is 1 if there are any. With --staged it sends the added lines to your own envx server, which answers with names, and it also knows what the keys of well-known providers look like. A commit is never blocked because the server can't be reached. End a line with envx:allow if it is meant to be there.

- `--history` also everything that was ever committed
- `--staged` only what the next commit would add. Fast, made for a git hook
- `--hook` check every commit from now on: installs a git hook in this repository
- `--ai` the settings files of AI tools, here and in your home folder

```bash
envx scan --hook
```

### `envx check`

Is everything there that the code needs?. Looks for required variables without a value, values of the wrong kind, and names that the code reads but envx doesn't have. The exit code is 1 for the first two, and with --strict for all three. In a monorepo it checks every service.

- `--strict` also fail if the code reads a variable that envx doesn't have
- `--no-code` don't look at the code
- `--ignore <names>` names in the code that are fine, separated by commas (FOO,BAR_*)
- `--json` print JSON for other programs

```bash
envx check -e main
```

### `envx require [KEY ...]`

Say which variables the code needs. envx then warns when one is missing, and waits with starting a deployment. Without names it lists the rules. Rules hold no values, everybody in the project sees them.

- `--in <environments>` where it is required, such as main or stage,main (default: everywhere)
- `--about <text>` what it is for
- `--kind <kind>` what the value has to be: url, number, bool or json
- `--example <text>` an example, for .env.example. Never a real secret
- `--off` forget the rule

```bash
envx require STRIPE_KEY --in stage,main --about "Payments"
```

### `envx example`

Write .env.example, or TypeScript types, with names and no values.

- `--format <format>` dotenv, or ts for TypeScript types
- `-o, --output <file>` write to this file (default .env.example, or env.d.ts)
- `--stdout` print instead of writing a file
- `--check` write nothing, exit with 1 if the file is out of date

```bash
envx example --check
```

## Running the server

```
envx server                     start the server
envx admin <command>            reset a password, back up, test email (envx admin alone lists them)
envx keygen                     make a master key
```

## More

### `envx completion <bash|zsh|fish|powershell>`

Completion for your shell.

```
bash:        eval "$(envx completion bash)"  in ~/.bashrc
zsh:         eval "$(envx completion zsh)"  in ~/.zshrc, after compinit
fish:        envx completion fish > ~/.config/fish/completions/envx.fish
powershell:  envx completion powershell | Out-String | Invoke-Expression  in $PROFILE
```

```bash
eval "$(envx completion bash)"
```

### `envx help [command]`

This text, or more about one command.

```bash
envx help set
```

### `envx version`

The version of this program.

```bash
envx version
```
