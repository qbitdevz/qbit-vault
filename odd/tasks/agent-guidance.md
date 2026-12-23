# Feature: the agent unlocks and reuses stored credentials without the user steering it

Status: decisions taken 2026-12-23 (ask_user_question, L2). Branch feat/agent-guidance.
Problem: with a locked vault the agent reports and stops instead of making the unlock dialog appear; with stored
credentials (Cloudflare, Dokploy) it asks for them again under another name or layer, and the user has to cancel.

## Specs

- S1. A locked vault makes the agent open the unlock dialog, never stop. User: "cuando esta bloqueada la bobeda o el
  vault sol avisa y corta pero nunca pide que la desbloquees o directamente te aparece el mensaje para poder la
  contraseña de desbloqueo. esto es molesto porque tenes que decirle o pedirle que el te lo pida para vos ingresar la
  contraseña." Every text the agent reads for a locked vault (the `vault_locked` hint, the hook messages
  `output withheld: ... (vault locked)`, `could not check this edit/prompt for secrets (vault locked)`, the Pi
  extension messages) tells it to call `secret_list` now, which opens the dialog, and not to ask the user to unlock.
  The current hint "call it again once the user has unlocked" reads as "wait for the user" and is replaced.
- S2. Hooks open the unlock dialog. User choice: "Además, los hooks abren el diálogo". A hook that needs the vault
  (post-bash, post-read, pre-write, user-prompt) and finds it locked opens the same agent unlock dialog the tools open:
  one dialog per vault home, the 60 s cancel cooldown, `QBIT_VAULT_NO_PROMPT_UNLOCK=1` turns it off. pre-bash never
  needs the vault and is unchanged. The hook timeouts installed by `sync` grow enough to type a passphrase.
- S3. Before asking for a new value, the user picks a stored one or says it is new. User: "yo creo que deberia avisar
  o listar los que tiene guardado y poder elegir o bien poder decirle si es nuevo o ya esta.. pero si o si deberia
  hacerlo ya que muchas veces una credencial o secreto puede usarse en varios proyectos (global) o bien solo en 1..
  mayormente cuando son servicios de infra en donde se despliega todo se comparte". When `secret_request` names a
  credential that does not resolve here and stored candidates exist (similar names visible here, and names stored in
  other projects, S4), the dialog lists them first: use one of them, or "it is new" (then the usual layer question,
  global or this project). Picking a candidate from another project moves it to the global layer, in the same dialog,
  as an explicit user action. The response tells the agent which stored name to use.
- S4. Names stored in other projects are visible by name only. User choice: "Mostrar solo el nombre". `secret_list`
  reports secrets stored in another project's layer by name (and its description), never a value, a grant or a way to
  use it from here, so the agent proposes reusing it instead of asking again. Supersedes
  `odd/tasks/repeat-requests.md` S1 "never another project's" for this purpose.
- S5. The skill always looks before it asks. User: "no se si es el prompt o skill que hace que el agente a veces no
  sepa bien que hacer en todos los casos". `SKILL.md`: `secret_list` before every `secret_request`; match by
  description and service, not only by name; use S4's other-project names; on a locked vault call `secret_list`.

## Tasks

| ID | Title | Specs | Route | Risk | Commit |
| --- | --- | --- | --- | --- | --- |
| T1 | Locked texts (refusal hint, hooks, Pi) + skill rules | S1, S5 | inline | 3 (contract hint text, skill) | 025e52e |
| T2 | Hooks open the unlock dialog; hook timeouts | S2 | worker | 2, 5 (guards, host config) | 16624f5 |
| T3 | `secret_list` names in other projects | S4 | worker | 2, 3 (threat model, contract field) | 7b1a9de |
| T4 | Pick stored or new in the request dialog; move to global | S3 | worker | 1, 2 (moves a record) | |
| T2b | A hook whose 150 s budget ends the dialog starts the 60 s cooldown like a timed-out dialog | S2 | worker | 2 | b431450 |
| T2c | Native review correction of T2: only a registration with `--unlock` opens the dialog | S2 | worker | 2, 5 | 644fdd7 (ec46467) |
| T4b | Picks move all or nothing; no impossible candidate; refusal name | S3 | worker | 1, 2 | 7a5c717 |
| T4c | Every pick check inside the one write; grants computed first, vault restored if they cannot be saved | S3 | worker | 1, 4 | 2e79e7f |
| T4d | Save the grants from a private copy; regression tests; honest post-write failure text | S3 | worker | 1 | fef4cbf |
| T5 | Leak battery, CONTRACT/THREAT_MODEL/CLI docs, changelog | S1-S5 | inline | none | |

## Log

- L1. 2026-12-23. User: "noto que el agente cuando trabaja con el vault hay cosas que no decide bien, por ejemplo
  cuando esta bloqueada la bobeda o el vault sol avisa y corta pero nunca pide que la desbloquees o directamente te
  aparece el mensaje para poder la contraseña de desbloqueo. esto es molesto porque tenes que decirle o pedirle que el
  te lo pida para vos ingresar la contraseña. tambien he notado que tiene credenciales o secretos ya guardado y no los
  busca bien, los vuelve a pedir. me paso con la api key de CF que estaba guardada y me volvio a pedirla.. o dokploy
  tambien, deberia chequear bien si es global o del proyecto y ver si no esta ya guardada antes de volver a pedirla,
  porque sino la pide y tengo que cancelar todo y aclararle cual es. yo lo puedo hacer pero para un usuario normal es
  molesto"
- L2. 2026-12-23. Decisions: locked → "Además, los hooks abren el diálogo"; similar name → (custom) "que formulario?
  yo creo que deberia avisar o listar los que tiene guardado y poder elegir o bien poder decirle si es nuevo o ya
  esta.. pero si o si deberia hacerlo ya que muchas veces una credencial o secreto puede usarse en varios proyectos
  (global) o bien solo en 1.. mayormente cuando son servicios de infra en donde se despliega todo se comparte"; other
  project → "Mostrar solo el nombre". Follow-up: "no se si es el prompt o skill que hace que el agente a veces no sepa
  bien que hacer en todos los casos".
- L3. 2026-12-23. Exploration evidence: tools open the dialog (`internal/cli/session.go:97-103`); hooks use
  `openSessionQuiet` (`internal/cli/hookcmd.go:116-119`); hint `internal/refusal/refusal.go:71`; similar names only
  in the SAVE form (`internal/cli/similar.go`); hook timeouts 30 s (`internal/hosts/claude/claude.go:39`,
  `internal/hosts/codex/hooks.go:17`).
- L4. 2026-12-23. T1 025e52e (assess: medium, review not due). T2 16624f5: post-bash, post-read, pre-write and
  user-prompt reuse agentPassphrase; dialog ≤120 s inside a 150 s hook budget; Claude/Codex/Pi hook timeouts 180 s
  (pre-bash 10 s); sync rewrites an old 30 s install. Gap found: a budget expiry starts no cooldown, so the next hook
  reopens the dialog (T2b). T3 7b1a9de: `other_projects` (name, kind, description, project label = repository base
  name, no path), capability row `other_project_names: 1`, capabilities stay 1.1 (CONTRACT.md:3 rule); unconfirmed
  worktree test narrowed to `secrets`. Pi README still says 30 s and package version 0.2.4 (T5).
- L5. 2026-12-23. T2b b431450: the budget uses `context.WithTimeoutCause(errHookBudget)`; `startUnlockCooldown`
  (internal/cli/unlockcooldown.go, the real file of the surface named cooldown.go) starts the cooldown when the budget
  ended the dialog. T5 docs 502fae8 (THREAT_MODEL L54, L55, R28; skill; changelog; Pi README). Slice: the branch is
  past 400 changed lines; publish as chained PRs (T1; T2+T2b; T3; T4; docs), user decides push/PR.
- L6. 2026-12-23. Independent verify: T2 S2 met, T3 S4 met (no blockers). Native review: T2b approved, T3 approved
  (13 non-blocking findings), T2 correction_required R4-hook-dialog-vs-old-host-timeout (CRITICAL): with a new binary
  and an old 30 s registration, a hook waiting for the dialog is killed by the host and fails open → T2c (plan 180
  correction lines). T4 9ab3f0b verify: S3 partial, blocker: two other-project picks are not all-or-nothing (4a/4b/4c)
  → T4b. Docs 6dcaa8d (skill `use`, THREAT_MODEL L56, L18). The whole branch exceeds the review budget
  (lens_context_budget_exceeded): review per commit in detached worktrees.
- L7. 2026-12-23. T2c ec46467 (174 correction lines of 180) in the review worktree; native review of T2 approved
  after the targeted validator (non-blocking R3-001 old-timeout skew, now covered by `--unlock`; R3-002 user-prompt
  with `--unlock` asks on every prompt while locked: by design, the user is at the keyboard, a cancel gives 60 s;
  R3-003 Pi test checks only the constant). Cherry-picked as 644fdd7; cli/hook/hosts green. T4b 7a5c717:
  `Vault.MoveManyAndPut` one locked write for all moves and new values, duplicate names refused at pick time,
  impossible candidates not offered, refusal `name` set, dead similar-names form line removed.
- L8. 2026-12-23. Native review T4 (9ab3f0b) and T4b (7a5c717) approved separately (together over budget). Re-verify
  of T4b: S3 partial, blocker: a project secret of the picked name set while the permission question is open still
  moved both records → T4c 2e79e7f (checks inside MoveManyAndPut, paused cwd, grants prepared then restorePair,
  audit from write ids, push only on change, alias = same name). T4c native review approved (WARNING
  R3-grants-body-alias-zeroed: `defer clear(gb)` before saving `pending` → T4d) and independent verify S3 met; open:
  an environment fault after the write leaves the move without a grant (documented in T4d, THREAT_MODEL L56).
- L9. 2026-12-23. T4d fef4cbf: `pending = bytes.Clone(out)` (RED: an in-place GrantsEditor saved the grants as zero
  bytes), verifier probes + reverse alias order pinned, CONTRACT.md honest about faults after the write. Native review
  approved (non-blocking: the post-write fault path has no automated test; the verifier reproduced it by hand).
  Skill: check `secret_list` after an `internal` request refusal.
- L10. 2026-12-23. Final checks on fe82963+: gofmt/vet clean, `go test ./...` 36 ok, Pi typecheck + 220 passed.
  `e2e/hosts-test.sh` 154/8 on the branch AND on origin/main: pre-existing `uninstall --purge` refusal of `<home>/run`
  (unlock locks, cooldown markers, runner dirs). Fixed in 3161676 (run/ accepted only when every entry has a shape
  qbit-vault writes), native review approved; e2e hosts 162 passed, 0 failed. e2e expectation for `--unlock` fe82963.
  Not run: install, upgrade, sync, unlock-once Docker batteries. Pending user decisions: push, PRs (chained slices
  below), the Pi extension version bump and pi-v* release (guard passes `--unlock`, 180 s timeout).
  Slices: (1) T1 025e52e; (2) T2 16624f5 + T2c 644fdd7 + fe82963 + T2b b431450; (3) T3 7b1a9de; (4) T4 9ab3f0b;
  (5) T4b 7a5c717 + T4c 2e79e7f + T4d fef4cbf; (6) docs 502fae8, 6dcaa8d, c9ae7b4, 4413f63, f6da85c; (7) purge fix 3161676.
