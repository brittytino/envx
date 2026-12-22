# Send variables to your hosting provider

envx can write the variables of an environment straight into the place where your app runs, and again whenever they change. Nobody copies them into a dashboard any more.

**Project → Settings → Hosting providers → Send to a provider** (admins). Choose the environment and service, the provider, and paste its token. envx checks the token and the place before it saves anything.

| Provider | Token | When the app gets a new value |
|---|---|---|
| **Vercel** | access token, with the scope of the right team | next deployment. envx can start one through a *deploy hook* |
| **Netlify** | personal access token | next deploy. envx can start one |
| **Render** | API key | next deploy. envx can start one |
| **Railway** | project token (best), or one of an account or workspace | Railway deploys by itself |
| **Cloudflare Workers** | API token with *Workers Scripts: Edit* | at once |
| **Fly.io** | `fly tokens create deploy -a your-app` | next deployment, or `fly secrets deploy` |
| **Heroku** | `heroku authorizations:create -s write-protected -d envx` | Heroku restarts the app by itself |
| **AWS Parameter Store** | an IAM user that may only use one path | when a program or ECS task starts and reads it |
| **Google Secret Manager** | a service account key | when a new Cloud Run revision or pod starts |

A usual setup: dev → *development*, stage → *preview*, main → *production*. For a monorepo, connect each service to its own project at the provider.

## What it does and doesn't touch

- **envx only changes variables it created there.** If a variable with the same name was there before, envx leaves it alone and tells you. *Replace the ones at …* takes it over, after asking.
- A variable you delete in envx is deleted there too. Deleting a whole project or environment in envx leaves the provider alone, so an app doesn't lose its settings by accident.
- Several changes in a row become one update and one deployment.
- If the provider can't be reached, envx tries again, less and less often, and admins get an alert. The state and the reason are on the same page.
- **Remove** asks whether the variables should stay there or go as well.

## Keep in mind

- The provider then has a copy of the values. Its own access rules decide who can see them there.
- Tokens are stored encrypted, and nobody can read them back. Give each one as few rights as possible.
- When the person who brought a token leaves, envx reminds you to replace it.
- AWS Parameter Store doesn't take empty values, or values over 4 KB. envx lists what it left out.

An IAM policy for AWS that allows only `/shop/main`:

```json
{ "Version": "2012-10-17", "Statement": [{ "Effect": "Allow",
  "Action": ["ssm:GetParametersByPath", "ssm:PutParameter", "ssm:DeleteParameters"],
  "Resource": ["arn:aws:ssm:REGION:ACCOUNT:parameter/shop/main", "arn:aws:ssm:REGION:ACCOUNT:parameter/shop/main/*"] }] }
```

Your provider isn't here? `envx run -e main -- ./start.sh` works everywhere with a read-only token, and so does `envx pull` in a build step.

## Coolify, Dokploy and Kubernetes

These can read from HashiCorp Vault, and envx answers the same questions (version 2 of the key/value store, read only). Nothing is copied ahead of time: they ask envx when they deploy.

1. In envx, make an access token for one environment: `envx token create --name coolify -e main -s api`.
2. In [Coolify](https://coolify.io/docs/integrations/security/secret-managers) or [Dokploy](https://docs.dokploy.com/docs/core/secrets-providers), add HashiCorp Vault as a source of secrets, with

| | |
|---|---|
| Address | `https://env.example.com` |
| Token | the access token |
| Mount | any name, such as `secret` |
| Path | `organization/project/environment`, or `organization/project/environment/service` |

To try it by hand:

```bash
curl -H "X-Vault-Token: $ENVX_TOKEN" https://env.example.com/v1/secret/data/acme/shop/main/api
```

With the External Secrets Operator, use its `vault` provider with `version: v2` and token authentication.

Every read is in the activity log, like any other. If envx runs on a private address, the panel may refuse it until you allow that address there. **It works with the official `vault` program, and was not tried with the panels themselves yet.** Please [tell us](https://github.com/brittytino/envx/issues) how it goes.

## Deployments wait for required variables

If you marked a variable as required (Compare page, or `envx require KEY --in main`) and it is missing, envx still sends the variables but doesn't start the deployment. The reason is on the same page. Add the value, and the deployment starts by itself.
