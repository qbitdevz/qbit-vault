#!/usr/bin/env bash
# Runs inside the VHS container (see make.sh). Builds a throwaway demo vault
# with obviously fake values. The scripted prompt backend answers the prompts
# from files, so nothing here needs a person or a real secret.
set -euo pipefail

export HOME=/root/demo
export QBIT_VAULT_HOME=$HOME/vault
export XDG_RUNTIME_DIR=/dev/shm/demo-runtime   # tmpfs: lets `unlock` cache the key
export QBIT_VAULT_PROMPT=scripted
export QBIT_VAULT_SCRIPTED_PASSPHRASE_FILE=$HOME/.passphrase
export QBIT_VAULT_SCRIPTED_ANSWERS=$HOME/.answers
export QBIT_VAULT_SCRIPTED_TRANSCRIPT=$HOME/.transcript
export QBIT_VAULT_NO_REMOTE=1
export QBIT_VAULT_NO_UPDATE_CHECK=1

mkdir -p "$HOME/.claude" "$XDG_RUNTIME_DIR" "$HOME/work/acme-api/.git"
chmod 700 "$XDG_RUNTIME_DIR"
printf '%s\n' 'demo-passphrase-not-a-secret' >"$HOME/.passphrase"

answers() { printf '%s\n' "$@" >"$QBIT_VAULT_SCRIPTED_ANSWERS"; }
qv() { qbit-vault "$@" >/dev/null; }

answers
qv init --passphrase --agents claude-code

answers 'demo-github-value-not-real'
qv set GITHUB_TOKEN --global --kind secret --description 'GitHub CLI and API access' --binaries gh,git
answers 'demo-openai-value-not-real'
qv set OPENAI_API_KEY --global --kind secret --description 'OpenAI API, used by the eval scripts'
answers 'demo-database-value-not-real'
qv set DB_PASSWORD --global --kind secret --description 'Staging database password' --sensitive
answers 'demo-aws-value-not-real'
qv set AWS_SECRET_ACCESS_KEY --global --kind secret --description 'AWS sandbox account secret key' --sensitive
answers 'demo-acme-value-not-real'
(cd "$HOME/work/acme-api" && qv set ACME_API_TOKEN --project --kind secret --description 'Token for the acme-api service')

# Two session grants, confirmed on the (scripted) prompt like a user would.
for name in GITHUB_TOKEN OPENAI_API_KEY; do
  answers y
  qv grant "$name" --global --scope session --session demo:vhs-1
done

# Two SSH keys, so `list`, `ssh-list` and the TUI have something to show: one
# generated in the vault, one imported from a throwaway key made right here.
qv ssh-keygen SSH_DEPLOY_KEY --global --comment deploy@acme
ssh-keygen -q -t rsa -b 3072 -N '' -C legacy@acme -f "$HOME/legacy_key"
qv ssh-import SSH_LEGACY_KEY --global --comment legacy@acme --file "$HOME/legacy_key" --yes
rm -f "$HOME/legacy_key" "$HOME/legacy_key.pub"
answers y
qv grant SSH_DEPLOY_KEY --global --scope session --session demo:vhs-1

qv unlock
: >"$QBIT_VAULT_SCRIPTED_ANSWERS"

# What the exec in cli.tape runs: a script that prints the injected token.
cat >"$HOME/work/acme-api/show-token.sh" <<'SH'
echo "calling api.openai.com with key $OPENAI_API_KEY"
SH
