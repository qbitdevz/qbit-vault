# Naming secrets

One credential, one name. An agent that cannot find a stored secret asks the user to store it again, so names must
be predictable: two agents that never talked should pick the same name for the same credential.

## The rule

1. **UPPER_SNAKE only**: `A-Z`, `0-9` and `_`, starting with a letter, at least two tokens.
2. **A program reads a fixed variable?** Use that name: `GITHUB_TOKEN`, `AWS_ACCESS_KEY_ID`, `NPM_TOKEN`.
3. **Otherwise `SERVICE_INSTANCE_DATA`:**
   - `SERVICE`: the product or protocol (`DOKPLOY`, `SSH`, `POSTGRES`, `CLOUDFLARE`).
   - `INSTANCE`: only when there is more than one of that service. One token for the environment, organization or
     host, without inner underscores (`TEC5DEV`, `PROD`, `PERSONAL`).
   - `DATA`: one of `URL`, `HOST`, `PORT`, `USER`, `PASSWORD`, `TOKEN`, `API_KEY`, `KEY`, `SECRET`, `ID`, `EMAIL`.
4. **Identifiers default to text.** A name whose last token is `USER`, `USERNAME`, `LOGIN`, `EMAIL`, `EMAILS`, `URL`,
   `URI`, `HOST`, `HOSTNAME`, `DOMAIN`, `PORT`, `ID`, `ACCOUNT`, `REGION` or `ENDPOINT` holds an identifier, so a new
   entry with that name is stored as `text` (not checked in prompts, still redacted in command output) unless you
   choose `secret` in the dialog or with `set --kind secret`. Every other name is `secret`. Credentials win: a name
   with `WEBHOOK`, `TOKEN`, `KEY`, `APIKEY`, `SECRET`, `PASS`, `PASSWORD`, `PASSWD` or `PWD` anywhere in it
   (`SLACK_WEBHOOK_URL`, `API_KEY_ID`; plurals and `CREDENTIAL(S)` too) stays `secret`, and so does a value that
   carries a credential (`postgres://admin:password@db/app`, `https://…?access_token=…`, `host=db password=…`), even
   when its name ends in `URL`. Existing entries never
   change by this rule: `qbit-vault edit NAME --kind text` changes one, `qbit-vault reclassify` the ones that look like
   identifiers.
5. **Always a description** naming the service, the instance and the account:
   `Dokploy tec5 dev: API key of user deploy`.

| Credential | Name |
| --- | --- |
| GitHub token read by `gh` | `GITHUB_TOKEN` |
| Tec5 development Dokploy | `DOKPLOY_TEC5DEV_URL`, `DOKPLOY_TEC5DEV_API_KEY` |
| A second, personal Dokploy | `DOKPLOY_PERSONAL_URL`, `DOKPLOY_PERSONAL_API_KEY` |
| SSH to the Tec5 development host | `SSH_TEC5DEV_HOST`, `SSH_TEC5DEV_USER`, `SSH_TEC5DEV_KEY` |
| A single Postgres | `POSTGRES_URL` |

## SSH keys

An SSH key pair is two entries: `SSH_<HOST>_KEY` (the private key, a secret) and `SSH_<HOST>_KEY_PUB` (the public key
line, a `text` entry), next to `SSH_<HOST>_HOST` and `SSH_<HOST>_USER`. `qbit-vault ssh-keygen SSH_TEC5DEV_KEY`
generates the pair inside the vault and stores both under those names (`_PUB` is always appended to the name you
give, so the name may have at most 60 characters); the private key is never written to disk, only to the vault.
A key you already have comes in with `qbit-vault ssh-import SSH_TEC5DEV_KEY --file PATH` (same two entries), and an agent that needs a new one asks the vault with `secret_request` and `generate: "ssh-ed25519"` (it receives only the public key; you approve it in a dialog). `qbit-vault ssh-list` shows what is stored and `qbit-vault ssh-rm SSH_TEC5DEV_KEY` removes the key with its public entry.
Use it through the per-command SSH agent: `qbit-vault exec --ssh-agent SSH_TEC5DEV_KEY -- ssh user@host` (no `-i`), or, for a tool that needs a key file, as a file: `qbit-vault exec --secret-file KEY=SSH_TEC5DEV_KEY -- ssh -i "$KEY" user@host`.

## Reuse before you name

Before asking for a new secret, list what is stored (`qbit-vault list`, or `secret_list` for an agent). A stored name
for the same credential wins over any name a skill, a document or memory suggests. When an agent asks to save a name
that looks like a stored one, the save dialog shows the stored names; cancel and tell the agent to use them.

## Fixing names that are already stored

- `qbit-vault rename OLD NEW` renames a secret and keeps its value; its permissions end and are asked again.
- `qbit-vault alias NAME ALIAS` gives a secret a second name in its layer, for a tool or a skill that insists on
  another one (`qbit-vault unalias ALIAS` removes it). An alias is another name of the same record, not a copy: an
  agent that asks for the alias finds the stored secret, a permission given through either name covers both, and a
  command run with the alias sees the value under the alias (`$TEC5_DEV_DOKPLOY_URL`), not under the secret's own
  name. Only you can create one; an agent cannot. The alias must be a valid name that no secret or alias of that
  layer uses and, like any injected variable, one that does not change how a command starts (`PATH`, `LD_PRELOAD`).
  `list` and `describe` show the aliases of each secret, and they travel with the secret through export, import and
  sync.

`qbit-vault set` and the save dialog warn about a name that does not follow rule 1; they never refuse it.
