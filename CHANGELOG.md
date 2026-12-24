# Changelog

What each version added, newest first. To update, run the command you installed envx with again. Your data is converted by itself.

## v0.7.0 (24 December 2026)

- **GitHub sign-in connects by itself.** Press *Continue with GitHub* with an account that envx doesn't know yet, sign in with your password once, and GitHub is enough from then on. Before, envx only said that sign-up is by invitation.
- **Activity in numbers:** a radar of what your organization did, compared with the period before, events per day, when people work, and the most active people and projects. Click any of it to see its events in the log.
- **Two-factor:** download the recovery codes and the setup key as files, and get new recovery codes when you lost yours.
- **A quiet reminder** for people without two-factor. *Not now* hides it for weeks. Admins can send everybody one e-mail about it, at most once a week.
- **Help** in the menu: the guides, and where to report a problem, suggest a feature or contribute.

## v0.6.1 (24 December 2026)

- **Every error has its own screen,** with a picture, what happened in plain words, and a button for the next step: no connection, server restarting, page not found, locked, wrong network, expired links and more.
- **envx comes back by itself.** When the server can't be reached, the page keeps looking and opens again as soon as it answers.
- **Pictures on empty pages,** and an icon on every empty list, message and confirmation.
- **Fixed:** opening envx while the server restarts could show a blank page, and a mistyped address showed plain text.

## v0.6.0 (23 December 2026)

- **A new look for the web app.** A sidebar on the computer, a bar at the bottom on the phone, larger text and an icon for everything.
- **Dark and light theme.** Switch in the sidebar, on the sign-in page or under *Account*. It can also follow your device.
- **A start page for each organization:** what needs you, the most used actions, all projects and the last 7 days.
- **Search:** Ctrl K (⌘ K on a Mac) opens any page, project or action.
- **Changed:** the *Console* is gone. Its pages are in the menu now, under *People*, *Security* and *Setup*.

## v0.5.0 (23 December 2026)

- **After a breach:** a list of everything envx sent to a provider, and what you have replaced so far.
- **Required variables:** `envx require` and `envx check`. A missing one holds the deployments that envx starts.
- **`envx example`** writes `.env.example`, or types for TypeScript.
- **`envx scan --hook`** stops a commit that contains one of your real values. `envx scan --ai` looks into the settings of AI tools.
- **`envx run --mask`** hides secrets in the output. It is on by itself when an AI tool runs the command.
- **Coolify, Dokploy and External Secrets** can read from envx, in the format of HashiCorp Vault.
- **Signed releases:** you can check that a download was built from this repository.
- **Changed:** only people who can change main can mark a variable as required there.

## v0.4.0 (22 December 2026)

- **Hosting providers:** Vercel, Netlify, Render, Railway, Fly.io, Heroku, Cloudflare Workers, AWS Parameter Store and Google Secret Manager are updated after every change.
- **Claude connector** at `/mcp`, with its own rights.
- **E-mail and GitHub sign-in** are set up in the web app, with a guide for the first administrator.

## v0.3.1 (22 December 2026)

- **`envx login`** opens the browser, and one click signs the terminal in. Over SSH it shows a short code.
- **Removed:** the npm package. The one-line installers replace it.

## v0.3.0 (22 December 2026)

- **dev, stage and main** in every project, with Promote. Older projects are renamed, and their values stay.
- **Console for organizations:** groups, guests, rules, temporary access, access reviews and evidence for auditors.
- **Single sign-on** with OpenID Connect, and **CI without stored tokens** for GitHub Actions and GitLab.
- **Trash**, going back to a moment, and personal values.
- **Checked daily backups**, restore, key rotation and metrics.

There was no v0.2.

## v0.1.0 (22 December 2026)

The first release: encrypted variables with history, organizations and roles, monorepos, the command line, the web app, GitHub sign-in, sync to GitHub Actions secrets, approvals, two-factor, and the AWS stack.
