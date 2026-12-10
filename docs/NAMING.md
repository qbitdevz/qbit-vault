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
4. **Always a description** naming the service, the instance and the account:
   `Dokploy tec5 dev: API key of user deploy`.

| Credential | Name |
| --- | --- |
| GitHub token read by `gh` | `GITHUB_TOKEN` |
| Tec5 development Dokploy | `DOKPLOY_TEC5DEV_URL`, `DOKPLOY_TEC5DEV_API_KEY` |
| A second, personal Dokploy | `DOKPLOY_PERSONAL_URL`, `DOKPLOY_PERSONAL_API_KEY` |
| SSH to the Tec5 development host | `SSH_TEC5DEV_HOST`, `SSH_TEC5DEV_USER`, `SSH_TEC5DEV_KEY` |
| A single Postgres | `POSTGRES_URL` |

## Reuse before you name

Before asking for a new secret, list what is stored (`qbit-vault list`, or `secret_list` for an agent). A stored name
for the same credential wins over any name a skill, a document or memory suggests. When an agent asks to save a name
that looks like a stored one, the save dialog shows the stored names; cancel and tell the agent to use them.

## Fixing names that are already stored

- `qbit-vault rename OLD NEW` renames a secret and keeps its value; its permissions end and are asked again.
- `qbit-vault alias NAME ALIAS` gives a secret a second name, for a tool or a skill that insists on another one.

`qbit-vault set` and the save dialog warn about a name that does not follow rule 1; they never refuse it.
