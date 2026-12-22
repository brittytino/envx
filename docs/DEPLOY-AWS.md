# Deploy on AWS

One CloudFormation stack, [`deploy/aws/envx.yaml`](../deploy/aws/envx.yaml). It creates everything it needs and **touches nothing that already exists** in your account.

> Status: the template lints clean, and its boot script has been run end to end with real containers and simulated AWS calls. It has **not** yet been deployed to a real AWS account. Treat your first deploy as a trial, before storing real secrets.

| Created | Purpose | When you delete the stack |
|---|---|---|
| VPC, subnet, internet gateway, network interface | Its own private network | deleted |
| Security group | Ports 80 and 443 only. No SSH. | deleted |
| EC2 instance (`t4g.micro`) + Elastic IP | Runs envx and Caddy (automatic HTTPS) | deleted |
| Encrypted data volume | The database | **final snapshot kept** |
| Secret: master key | Decrypts the database. Never stored on the data volume. | **kept** |
| Secret: extra settings, SSM parameter: settings | Configuration | deleted |
| IAM role | Reads only the three items above, plus Session Manager | deleted |
| Snapshot policy | Daily backup, 14 kept. envx also makes its own checked copy every day, on the data volume | deleted |

Rough cost: a t4g.micro, 20 GB of disk, one public IPv4 address and two secrets, about **$12-14 per month**. Check the AWS calculator for your region.

**One server is enough, and envx is built for exactly one.** Limited to a single processor core on a test machine, it answered about 1,000 pulls of 100 variables per second and stayed under 60 MB of memory. Don't start a second one beside it: the database is a file on this server's disk. If the server is down, apps that already run keep their values; only new `envx run` and `envx pull` calls wait for it.

## Deploy from your browser

1. Sign in to the AWS console, pick your region at the top right, and open **CloudShell** (the terminal icon, or <https://console.aws.amazon.com/cloudshell/home>).
2. Paste:

```bash
curl -fsSL https://raw.githubusercontent.com/brittytino/envx/main/install/aws.sh | sh
```

It shows the account, region and cost, asks for your domain, and creates nothing until you type `y`. After 5 to 10 minutes it prints the DNS record to add and the private link for your administrator account. Then turn on two-factor under **Account**.

**To update envx**, run the same command again. Your data stays.

You need permission to create IAM roles. An administrator user has it.

## Deploy with the AWS CLI

Skip this if you used CloudShell.

This is one line, so it works in PowerShell too:

```
aws cloudformation deploy --stack-name envx --template-file deploy/aws/envx.yaml --capabilities CAPABILITY_IAM --parameter-overrides DomainName=env.example.com
```

It only succeeds once envx is actually answering. No domain yet? Leave out `--parameter-overrides …` to try it over plain HTTP. **Don't store real secrets until you use a domain:** without HTTPS they travel unencrypted.

1. **See the outputs:** `aws cloudformation describe-stacks --stack-name envx --query "Stacks[0].Outputs" --output table`
2. **DNS:** create an `A` record for your domain pointing to `ElasticIp`. The certificate is issued automatically once DNS works.
3. **First account:** open a shell on the server (EC2 console → the instance → *Connect* → *Session Manager*, nothing to install) and run `sudo envx-setup-link`. Open the link it prints. Nobody without it can claim your server.
4. Turn on two-factor under **Account**.

Other parameters: `AllowedCidr` (limit to an office or VPN range; HTTPS certificates need port 80 or 443 open to the internet when they are issued and renewed), `SignupMode`, `InstanceType` with `Architecture`, `DataVolumeGiB`, `ImageUri`.

## Optional settings (GitHub login, e-mail)

**You don't need this section for most setups:** e-mail and GitHub sign-in can be set in the web app, under **Server**. [Step by step](GETTING-STARTED.md#4-e-mail). Use it if you would rather keep them in Secrets Manager.

Put them in the secret from the `ExtraSettingsSecretArn` output. In the console: Secrets Manager → that secret → *Edit* → *Plaintext*:

```json
{
  "ENVX_GITHUB_CLIENT_ID": "…",
  "ENVX_GITHUB_CLIENT_SECRET": "…",
  "ENVX_SMTP_URL": "smtp://user:password@email-smtp.us-east-1.amazonaws.com:587",
  "ENVX_SMTP_FROM": "envx@example.com"
}
```

Then on the server: `sudo envx-update`. Test mail with `sudo envx-admin test-email you@example.com`. The same place takes `ENVX_METRICS_TOKEN` and `ENVX_OIDC_…`. Single sign-on is easier to set up in the web app, under **Server**.

Special characters in the SMTP password must be URL-encoded (`+` → `%2B`, `/` → `%2F`).

## Operate

| On the server | |
|---|---|
| `sudo envx-update` | Re-read settings, pull the latest image, restart. Data is untouched; a few seconds of downtime. |
| `sudo envx-update ghcr.io/brittytino/envx:v0.4.0` | Same, with a specific version |
| `sudo envx-admin status` | Is everything all right |
| `sudo envx-admin reset-password a@b.com` | Rescue a locked-out user (also turns off their 2FA) |
| `sudo docker logs envx` · `sudo docker logs caddy` | Logs |
| `sudo cat /var/log/envx-bootstrap.log` | First-boot log |
| `sudo dnf upgrade --releasever=latest`, then reboot | Operating-system updates |

**Changing a parameter** (for example adding a domain): run the deploy command again with the new value, then `sudo envx-update` on the server. `DomainName`, `SignupMode` and `ImageUri` never touch the instance. Changing `InstanceType` can make AWS replace the instance if a newer Amazon Linux exists; the data volume can't be attached twice, so that update would roll back. Resize from the EC2 console instead.

## Restore a backup

Deploy a **new** stack from a snapshot, using the old stack's master key:

```
aws cloudformation deploy --stack-name envx-restored --template-file deploy/aws/envx.yaml --capabilities CAPABILITY_IAM --parameter-overrides DomainName=env.example.com RestoreSnapshotId=snap-… ExistingMasterKeySecretArn=arn:aws:secretsmanager:…
```

Without that secret the snapshot can't be decrypted by anyone, including you. Don't delete it.

## If the deploy fails

CloudFormation rolls back and removes what it created. To look at the server first, add `--disable-rollback` and read `/var/log/envx-bootstrap.log`. The usual cause is an image the instance can't pull (the GHCR package must be public).

## Remove everything

`aws cloudformation delete-stack --stack-name envx`. Then delete the leftover snapshots and the master-key secret yourself, once you are sure you don't need the data.
