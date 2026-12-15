# Promo video (LinkedIn and Instagram)

Four ~60 s videos that show QBit Vault working end to end, with the new SSH keys of v1.15:

| File (in `out/`, git-ignored) | Format | On-screen text |
| --- | --- | --- |
| `promo-en-9x16.mp4` | 1080x1920 (Reels, Stories, LinkedIn vertical) | English |
| `promo-es-9x16.mp4` | 1080x1920 | Spanish (voseo) |
| `promo-en-16x9.mp4` | 1920x1080 (LinkedIn feed, YouTube) | English |
| `promo-es-16x9.mp4` | 1920x1080 | Spanish (voseo) |

H.264 High, yuv420p, 30 fps, AAC 48 kHz, `faststart`, well under 100 MB each. The 9:16 versions keep every text and every real window inside the Instagram safe zones (250 px free at the top, 320 px at the bottom). Renders are never committed (`assets/promo/out/` is in `.gitignore`); `out/contact-*.png` are contact sheets (one frame every 5 s) to check a render at a glance.

## Regenerate

```bash
bash assets/promo/make.sh                      # all four
PROMO_LANGS=es PROMO_FORMATS=916 bash assets/promo/make.sh   # one
```

Needs on the host: Go, Docker, `ffmpeg` and `ffprobe`, Node 22+, Google Chrome or Chromium (`CHROME=/path` to choose), Python 3. It takes about ten minutes. Nothing is installed on the host, and **nothing is read from your vault, your home or your SSH folder**: the app runs in throwaway containers with fake values and a throwaway SSH key generated there.

## Storyboard

| Time | Scene | What you see | Real or animated |
| --- | --- | --- | --- |
| 0 - 2.2 s | Hook | A question, no logo: "Where do your AI agent's API keys end up?" | animation |
| 2.2 - 7 s | Problem | Agents need keys, tokens and SSH keys and end up with them in chats and `.env` files | animation |
| 7 - 11 s | Intro | qbitdev logo draws, then QBit Vault + bit0 + the tagline | animation |
| 11 - 22 s | How it works | `qbit-vault set` (value typed in the real dialog), then an agent asks to use it (real permission dialog), the command output comes back `[REDACTED:OPENAI_API_KEY]` | **real app** |
| 22 - 36 s | NEW: SSH keys | `ssh-import` (the original file is wiped after a real confirmation), `ssh-list`, `grant`, `exec --ssh-agent CI_KEY -- ssh-add -l` | **real app** |
| 36 - 49 s | The agent asks | The agent asks to generate an SSH key (real dialog) and gets only the public key; `ssh-export --private` asks twice for a passphrase and for a confirmation (real dialogs) | **real app** |
| 49 - 55 s | And also | Bullets (global or per project, encrypted export, dialogs in English and Spanish, Linux, macOS, Windows) next to a tour of the real TUI | animation + **real TUI** |
| 55 - 60 s | Outro | "With your OK.", the install one-liner, github.com/qbitdevz/qbit-vault | animation |

On-screen text lives in `motion/text.json` (EN and ES). The Spanish version also runs the app in Spanish (`QBIT_VAULT_LOCALE=es`, and the agent's `locale: es-ES`), so every dialog in it is the real Spanish dialog.

## How it is made

```
make.sh
 |- go build            qbit-vault (no e2eprompt tag: real prompts) + e2e/mcpclient
 |- docker/             Ubuntu 22.04 desktop image: Xvfb, openbox, xfce4-terminal, zenity, xdotool, ffmpeg
 |- desktop/scenario.sh (inside the container) drives the app like a person and records the X display
 |- music/synth.py      the background track
 |- compose.py          cuts the recording by its marks, decides the timeline
 |- motion/render.mjs   animated graphics (HTML + CSS stepped frame by frame in headless Chrome) with alpha
 `- compose.py encode   recording + graphics + music -> MP4
```

| Path | What it is |
| --- | --- |
| `docker/Dockerfile`, `docker/zenity-shim` | The desktop image (see "Honest notes" for the shim) |
| `desktop/lib.sh` | Helpers: start the desktop, type like a person (xdotool), find and answer the real dialogs, glide the pointer, record |
| `desktop/scenario.sh` | The whole run: `init`, `unlock`, `set`, an agent's `secret_request` and `secret_exec`, `ssh-import`, `ssh-list`, `grant`, `exec --ssh-agent`, an agent's `secret_request` with `generate`, `ssh-export --private`, the TUI. It logs `marks.txt` (seconds since the first frame) |
| `desktop/geometry-916.sh`, `geometry-169.sh` | Size of the recorded desktop for each format (9:16: 1140x1100, scaled by 0.947 into the frame; 16:9: 1920x880, 1:1) |
| `desktop/bin/agent`, `desktop/agent/*.json` | The "agent" window (see below) |
| `desktop/openbox/`, `desktop/gtk.css`, `desktop/terminalrc`, `desktop/bashrc` | The desktop look: window frames, dialog theme and terminal in the qbitdev palette |
| `desktop/prepare.sh` | Fake workspace: a project folder, a script that prints a key, a throwaway ed25519 key |
| `motion/index.html`, `motion/text.json`, `motion/layout.json`, `motion/render.mjs` | Motion graphics, texts and layout of both formats |
| `brand/` | Copies of what is used from the qbitdev brand kit (see "Brand") |
| `music/synth.py` | The music |

## Honest notes (what is and is not "the real thing")

- **Real:** the `qbit-vault` binary (built from this checkout, version string `v1.15.0`), its dialogs (zenity, the helper qbit-vault picks on a Linux desktop because `DISPLAY` is set and `QBIT_VAULT_PROMPT` is not), the vault, grants, redaction, the per-command SSH agent, the TUI. Every dialog is answered on screen: values are typed in the dialog (shown as dots), buttons are clicked with a pointer. All values are fake (`sk-demo-TESTSECRET-...`, `demo-passphrase-not-a-secret`) and the SSH keys are generated inside the container.
- **The agent is a stand-in.** There is no Claude Code in the container. The window "agent - MCP client" runs `desktop/bin/agent`, which starts `qbit-vault mcp` over stdio with the repository's own MCP test client (`e2e/mcpclient`, the one the hosts battery uses) under the session id `claude:promo0001`, sends the calls of `desktop/agent/*.json` (`secret_request`, `secret_exec`, `secret_request` with `generate: "ssh-ed25519"`) and prints what comes back. The tool calls, the dialogs and the answers are the app's; only the part that decides to call them is a script. That is why the dialogs read "Claude Code".
- **Desktop theme.** The window frames (openbox theme `qbit`), the dialog colors (`desktop/gtk.css`, a GTK 3 dark theme in the qbitdev palette) and the terminal colors are a desktop choice, like any user's dark theme. The dialogs are stock zenity.
- **`docker/zenity-shim`.** A 25-line shell script that the image puts over `/usr/bin/zenity` (the real one stays at `/usr/bin/zenity.real`). It only touches the `--text=` argument, for two cosmetic reasons, and never the words: (1) zenity reads the `--text` of an `--entry` dialog as a label with a mnemonic, so every `_` of a secret name disappears (`OPENAI_API_KEY` is drawn `OPENAIAPIKEY` in the "Save a secret" and passphrase dialogs; list and question dialogs are fine): the shim doubles the underscores, GTK's own escape. That looks like a bug of qbit-vault on Linux (the fix would be to escape `_` as `__` in `internal/prompt/native_tools.go` for the `--entry` form); it is reported here, not fixed. (2) The list, entry and question dialogs do not wrap long lines, so some (the one that says how long an agent may use a key, the export confirmation) are wider than a phone screen: the shim breaks lines longer than 46 to 56 characters at a space. Without the shim those windows would be cut off in the 9:16 frame.
- **Dialog placement.** openbox (rule in `desktop/lib.sh`) opens every dialog already at its place and, in 9:16, at the full width of the recorded desktop, so a dialog never shows at another size first.
- **Cuts.** The recording also contains `init` (two passphrase dialogs) and `unlock`; they are cut for length. The three real scenes are played at 1.05x (how it works) and about 1.2x (SSH scenes): typing and waiting are what gets faster. The `ssh-list` table is wide, so in 9:16 the terminal is zoomed out one step for that one command (the table then wraps cleanly between its column groups).
- **The pointer** is drawn by the recording (x11grab) and is small on purpose; it only shows where the clicks land.

## Music

`music/synth.py` **synthesizes** the track (Python standard library plus ffmpeg, no samples, no downloads): an ambient / electronic loop in A minor, 96 BPM, with a soft pad, bass, arpeggiated plucks and a very light pulse under the demos, resolving on the last chord. It is original to this repository, so there is nothing to attribute: it is covered by the repository's MIT license (`LICENSE`). `make.sh` high-passes and low-passes it a little and normalizes it to about -16 LUFS with `loudnorm`, with a 0.6 s fade in and a 2.4 s fade out. (A downloaded CC0 track was not used, to avoid fetching and trusting a third-party file.)

## Brand

The look follows the qbitdev brand guide (palette, gradient on one emphasis word, one strong glow per screen, 14 px fade-up entrances, hook / intro / scenes with a corner bug / outro, reel safe zones, Rioplatense voseo in Spanish). QBit Vault is the product; qbitdev is the author. `brand/` holds copies of the pieces used: the qbitdev isotype, the QBit Vault mark, the bit0 mascot renders (`bot3d-neutral`, `bot3d-aprobado`) and the fonts **Outfit**, **Inter** and **JetBrains Mono** (SIL Open Font License 1.1; their license texts are in `brand/fonts/LICENSE-*.txt`). Logos and the mascot belong to qbitdev and are used here by their owner.
