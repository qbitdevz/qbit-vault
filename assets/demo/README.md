# Demo assets

Recorded from the real binary with [VHS](https://github.com/charmbracelet/vhs) (in Docker), on a throwaway demo vault with obviously fake values. Nothing comes from a real vault.

| File | Shows |
| --- | --- |
| `../screenshots/tui-home.png` | The TUI home: sections, the list and the detail pane (names, descriptions and flags; the value is never shown). |
| `../screenshots/permission-dialog.png` | The real Windows dialog an agent's `secret_request` opens ("Allow use of a secret"), not recorded with VHS: captured from the real binary on a throwaway vault with a fake `GITHUB_TOKEN`, by a PowerShell script that grabs the window while the dialog is open (nothing is answered or granted). |
| `tui.gif` | A short tour of the seven sections: Secrets, Grants, Hosts, Audit, Sync, Doctor, Update, then back to Secrets and quit. |
| `cli.gif` | `qbit-vault list` (names only, SSH keys included), an `exec` whose child prints the value and gets it back as `[REDACTED:NAME]`, and `qbit-vault doctor` ending in `healthy`. |
| `ssh.gif` | SSH keys: `ssh-keygen` makes a key inside the vault, `ssh-list` shows names, types and fingerprints, `grant` approves its use, `exec --ssh-agent NAME -- ssh-add -l` lends it to one command through a per-command SSH agent (no key file) and `ssh-export NAME --public` prints the public key. |

## Regenerate

```bash
bash assets/demo/make.sh
```

Needs Go, Docker and network access (Git Bash on Windows works). It builds a Linux binary into a temp directory, installs `openssh-client` in the `ghcr.io/charmbracelet/vhs` container (the image has no `ssh-keygen` or `ssh-add`), runs `setup-demo.sh` there to create the demo vault, then records `tui.tape`, `cli.tape` and `ssh.tape` (the last one adds a key, so it runs last) and copies the four outputs into place. Nothing else is written to the repository.

- The demo vault is a passphrase vault in the container. Its prompts (values, grant confirmations, the passphrase) are answered by the scripted prompt backend, which exists only in binaries built with `-tags e2eprompt`. `make.sh` builds that binary for the recording only; it is never a release binary.
- The grants are made with `qbit-vault grant`, as a user would. Nothing is weakened. In `ssh.tape` the one approval is typed on screen (`qbit-vault grant`); the scripted backend only stands in for the dialog, and its answer file is written off camera.
- The demo vault holds nine fake secrets, among them two SSH keys: `SSH_DEPLOY_KEY` is generated in the vault and `SSH_LEGACY_KEY` is imported from a throwaway RSA key made in the container. Every private key is a throwaway; only public keys and fingerprints appear on screen.
- The version in the TUI header is `DEMO_VERSION` (default `v1.15.0`), set with `-ldflags` at build time. Override it: `DEMO_VERSION=v1.16.0 bash assets/demo/make.sh`.
- Terminal: 1400 px wide, font size 17 (15 in `ssh.tape`, so the fingerprint table fits one line), the QBit Vault palette from `design/system.md` (background `#07121B`). Edit the `.tape` files to change size, theme or pacing.
