#!/usr/bin/env bash
# Publishes this repository to GitHub as a PUBLIC repo with About text, topics and the MIT license.
# Requires the GitHub CLI, logged in as the owner:  gh auth login
#
#   ./scripts/publish-to-github.sh                 # -> brittytino/envx
#   ./scripts/publish-to-github.sh someone/other   # any owner/name
set -euo pipefail
cd "$(dirname "$0")/.."

REPO="${1:-brittytino/envx}"
ABOUT="Lightweight, free & open-source environment variable manager for teams. One tiny binary, monorepo-native, GitHub login + Actions secret sync, self-host on AWS."
TOPICS="env,dotenv,environment-variables,secrets-management,secrets,devops,self-hosted,golang,github-actions,monorepo,open-source,developer-tools,sqlite,pwa,aws,cloudformation,infisical-alternative,doppler-alternative"

gh auth status >/dev/null

if gh repo view "$REPO" >/dev/null 2>&1; then
  echo "Repository $REPO already exists - pushing to it."
  git remote get-url origin >/dev/null 2>&1 || git remote add origin "https://github.com/$REPO.git"
  git push -u origin main
else
  gh repo create "$REPO" --public --description "$ABOUT" --source=. --remote=origin --push
fi

gh repo edit "$REPO" --description "$ABOUT" --add-topic "$TOPICS" --enable-issues --enable-discussions

echo
echo "Published: https://github.com/$REPO"
echo "License:   MIT (detected from the LICENSE file; shown in the About box)"
echo "Topics:    $TOPICS"
