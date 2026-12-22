#!/bin/sh
# Puts envx on your own AWS account, or updates it. Paste into AWS CloudShell (the terminal icon in the AWS console):
#   curl -fsSL https://raw.githubusercontent.com/brittytino/envx/main/install/aws.sh | sh
# It creates ONE CloudFormation stack and touches nothing else. Optional: ENVX_DOMAIN, ENVX_STACK, AWS_REGION, ENVX_YES=1.
set -eu
main() {
  stack="${ENVX_STACK:-envx}"
  template="${ENVX_TEMPLATE:-https://raw.githubusercontent.com/brittytino/envx/main/deploy/aws/envx.yaml}"
  die() { echo "envx: $*" >&2; exit 1; }
  ask() { printf '%s' "$1" >&2; if [ "${ENVX_YES:-}" = 1 ]; then echo >&2; answer=""; else read -r answer < /dev/tty || die "needs a terminal to ask questions (or set ENVX_YES=1)"; fi; }
  command -v aws >/dev/null || die "the AWS command line is missing. Open AWS CloudShell in the AWS console and paste this there."
  account=$(aws sts get-caller-identity --query Account --output text) || die "not signed in to AWS"
  region="${AWS_REGION:-${AWS_DEFAULT_REGION:-$(aws configure get region 2>/dev/null || true)}}"
  [ -n "$region" ] || die "choose a region first, for example: export AWS_REGION=eu-central-1"
  export AWS_DEFAULT_REGION="$region" AWS_REGION="$region" AWS_PAGER=""

  status=$(aws cloudformation describe-stacks --stack-name "$stack" --query 'Stacks[0].StackStatus' --output text 2>/dev/null || echo none)
  case "$status" in
    none|REVIEW_IN_PROGRESS) mode=create;;
    ROLLBACK_COMPLETE|ROLLBACK_FAILED|DELETE_FAILED) die "an earlier attempt failed and left the empty stack \"$stack\". Delete it in the CloudFormation console, then run this again.";;
    *_IN_PROGRESS) die "the stack \"$stack\" is busy ($status). Try again in a few minutes.";;
    *) mode=update;;
  esac
  domain="${ENVX_DOMAIN:-}"
  echo "Account $account, region $region"
  if [ "$mode" = create ]; then
    echo "This creates one stack named \"$stack\": its own network, one small server, one encrypted disk with daily backups."
    echo "Nothing you already have is changed. AWS charges roughly 12 to 14 dollars a month for it."
    if [ -z "$domain" ]; then
      ask "Domain for envx, such as env.example.com (press Enter to try it without one): "; domain="$answer"
      [ -n "$domain" ] || echo "Without a domain there is no HTTPS. Fine for a look, not for real secrets."
    fi
    case "$domain" in *[!A-Za-z0-9.-]*) die "\"$domain\" is not a domain name. Leave out https:// and slashes.";; esac
    ask "Create it? [y/N] "
  else
    ask "\"$stack\" is already here. Update it to the newest envx? Your data stays. [y/N] "
  fi
  case "${ENVX_YES:-}$answer" in 1*|y|Y|yes) ;; *) echo "Nothing was changed."; exit 0;; esac

  tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
  curl -fsSL --retry 3 -o "$tmp/envx.yaml" "$template"
  echo "Working. This usually takes 5 to 10 minutes, and it only finishes once envx answers."
  set -- --stack-name "$stack" --template-file "$tmp/envx.yaml" --capabilities CAPABILITY_IAM --no-fail-on-empty-changeset
  [ -z "$domain" ] || set -- "$@" --parameter-overrides "DomainName=$domain"   # anything not named keeps its current value
  if ! aws cloudformation deploy "$@"; then
    echo "What went wrong:" >&2
    aws cloudformation describe-stack-events --stack-name "$stack" --output text \
      --query "StackEvents[?contains(ResourceStatus,'FAILED')].[LogicalResourceId,ResourceStatusReason]" 2>/dev/null | head -5 >&2 || true
    die "the deploy failed. AWS removes what it created."
  fi

  out() { aws cloudformation describe-stacks --stack-name "$stack" --query "Stacks[0].Outputs[?OutputKey=='$1'].OutputValue" --output text; }
  server=$(aws cloudformation describe-stack-resource --stack-name "$stack" --logical-resource-id Instance --query StackResourceDetail.PhysicalResourceId --output text)
  on_server() { # runs one command on the server through Systems Manager, no SSH
    id=$(aws ssm send-command --instance-ids "$server" --document-name AWS-RunShellScript --parameters "commands=[\"$1\"]" --query Command.CommandId --output text 2>/dev/null) || return 1
    n=0; while [ $n -lt 60 ]; do
      sleep "${ENVX_POLL:-3}"; n=$((n + 1))
      s=$(aws ssm get-command-invocation --command-id "$id" --instance-id "$server" --query Status --output text 2>/dev/null || echo Pending)
      case "$s" in Success) aws ssm get-command-invocation --command-id "$id" --instance-id "$server" --query StandardOutputContent --output text; return 0;; Pending|InProgress|Delayed) ;; *) return 1;; esac
    done; return 1
  }
  url=$(out Url); ip=$(out ElasticIp)
  if [ "$mode" = update ]; then
    echo "Restarting envx with the newest version"
    on_server envx-update >/dev/null || die "the stack is up to date, but the server did not confirm the restart. Open its shell (EC2 console, Connect, Session Manager) and run: sudo envx-update"
    echo "Done. envx is running at $url"; exit 0
  fi
  link=$(on_server envx-setup-link) || link=""
  echo; echo "envx is running."; echo
  case "$url" in https:*) echo "1. At your domain provider, add an A record:  $domain  ->  $ip"; echo "   HTTPS turns on by itself once that works."; next=2;; *) next=1;; esac
  if [ -n "$link" ]; then echo "$next. Create your administrator account with this private link:"; echo "   $link"
  else echo "$next. Get the private link for the administrator account: EC2 console, the \"$stack\" server, Connect, Session Manager, then run: sudo envx-setup-link"; fi
  echo; echo "To update later, run the same command again."
}
main
