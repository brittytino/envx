# Deploy envx on AWS (isolated)

`deploy/aws/envx.yaml` is a single CloudFormation stack. It creates **only its own resources** and doesn't reference, modify or share anything that already exists in your account.

> Status: the template passes `cfn-lint`. It has **not** yet been deployed end-to-end — do a trial deploy in a throw-away stack first and check the bootstrap log (`/var/log/envx-bootstrap.log`).

## What it creates

| Resource | Why | On `delete-stack` |
|---|---|---|
| Dedicated VPC `10.77.0.0/24`, 1 public subnet, IGW, route table | Isolation — nothing is shared with your other workloads | deleted |
| Security group (80/443 only, **no SSH**) | Minimal exposure | deleted |
| 1 × EC2 (`t4g.micro` by default), IMDSv2 only | Runs envx + Caddy (automatic HTTPS) in Docker | deleted |
| 1 × encrypted gp3 EBS **data volume** | Holds the SQLite database | **snapshotted, then deleted** |
| Elastic IP | Stable address for DNS | released |
| Secrets Manager secret (master key) | Master-key seed (kept **off** the data volume) | **retained** (you need it to read old snapshots) |
| Secrets Manager secret (GitHub OAuth) | Optional "Continue with GitHub" credentials, empty by default — see [GITHUB.md](GITHUB.md) | deleted |
| IAM role | Can read **only** those two secrets; plus SSM Session Manager for shell access | deleted |
| DLM policy + role | Daily snapshot of the data volume, keeps 14 | deleted |

No NAT gateway, no load balancer, no RDS, no S3 bucket. Roughly one small instance + ~20 GB of EBS + one public IPv4 address — on the order of **$10–12 per month**; confirm with the AWS pricing calculator for your region.

## Deploy

1. **Image.** Publish the image (the CI workflow pushes `ghcr.io/brittytino/envx` for tags `v*`, multi-arch), or build it yourself:
   ```bash
   docker buildx build --platform linux/arm64,linux/amd64 -t ghcr.io/brittytino/envx:latest --push .
   ```
   Make the package public, or the instance won't be able to pull it.

2. **Create the stack** (needs `CAPABILITY_IAM` because it creates its own roles):
   ```bash
   aws cloudformation deploy \
     --stack-name envx \
     --template-file deploy/aws/envx.yaml \
     --capabilities CAPABILITY_IAM \
     --parameter-overrides ImageUri=ghcr.io/brittytino/envx:latest DomainName=env.example.com
   ```
   Omit `DomainName` to try it over plain HTTP at the IP first.

3. **DNS.** Create an `A` record for your domain pointing at the `ElasticIp` output. Caddy gets a free certificate automatically (ports 80/443 must be reachable).

4. Open the `Url` output and **create the first account** — it becomes the administrator.

Useful parameters: `AllowedCidr` (restrict to your office/VPN), `SignupMode` (`invite`/`open`), `InstanceType`, `Architecture` (`arm64` with `t4g.*`, `x86_64` with `t3.*`), `DataVolumeGiB`.

## Operate

```bash
aws ssm start-session --target <InstanceId>      # shell, no SSH needed (see Outputs)
sudo envx-update                                 # pull the latest image and restart; data untouched
sudo envx-update ghcr.io/brittytino/envx:v0.2.0     # or pin a version
sudo docker logs envx
```

**Backups.** Daily EBS snapshots (14 kept) are automatic. To restore: create a volume from a snapshot, attach it to a new stack via a replacement deployment, keep the **same** master-key secret.

**Master key.** The key is derived from the Secrets Manager secret (`MasterKeySecretArn` output). Losing it means losing the ability to decrypt the data — don't delete the secret while you still need the data.

## Remove everything

```bash
aws cloudformation delete-stack --stack-name envx
```
Then, only if you are sure you no longer need the data, delete the retained secret and the final EBS snapshot manually.

## Hardening checklist

- Use a real domain (HTTPS) and set `AllowedCidr` to a VPN/office range if the team is small.
- Keep `SignupMode=invite`.
- Create separate **tokens per pipeline**, scoped to one environment/service; rotate by revoking.
- Review the audit log (Organization → Audit log).
