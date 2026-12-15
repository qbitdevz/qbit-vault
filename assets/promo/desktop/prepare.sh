#!/usr/bin/env bash
# Fake workspace of the demo, created inside the container: a project folder,
# a folder for the agent with a script that prints a key, and a throwaway SSH
# key. Everything here is generated now; nothing is read from the host.
set -euo pipefail
mkdir -p "$HOME/acme-api/.git" "$HOME/agent-work"
cat >"$HOME/agent-work/show-key.sh" <<'SH'
echo "calling api.openai.com with key $OPENAI_API_KEY"
SH
[ -e "$HOME/deploy_key" ] || ssh-keygen -q -t ed25519 -N "" -C "deploy@acme" -f "$HOME/deploy_key"
