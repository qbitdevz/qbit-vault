# Prompt helper

A **prompt helper** is a program you install (as root) on a machine that has no dialog to show, so qbit-vault's questions can be answered somewhere the agent cannot reach. The case is an agent that runs on a headless server (no display, no `zenity`, no supported coding host) while you sit at another machine: without a helper every question goes to the terminal of the command, which on that server is the agent's own shell (THREAT_MODEL R9).

The helper answers questions. It does not grant anything, mint anything or see anything of the vault: the **prompt token** that makes a grant valid is issued only by qbit-vault's own prompt flow, after the helper's answer (THREAT_MODEL R9, L48). The helper adds no way for the model to obtain a grant; it replaces the place the human answers.

## The one requirement

**The helper must show the question where the model's tools cannot click or type into it.** That means a separate OS-level window on the human's own machine, or a confirmation code shown only on another device that the human types back there. It does not mean a prompt on the server's terminal, a line written to a file the agent can write, a message in the agent's chat, or a local web page the agent's shell can `curl`: any of those lets the agent approve its own request, and then the helper only hides the problem. qbit-vault cannot check this; it is the contract between you and the helper you install, and `doctor` only reports which backend is active.

## Where it lives

qbit-vault runs the helper only from one of these two fixed paths, the first that exists:

1. `/usr/local/libexec/qbit-vault/prompt-helper`
2. `/usr/libexec/qbit-vault/prompt-helper`

Linux and macOS only. The path is never taken from `PATH`, an environment variable, a flag or a config file, so nothing the agent controls can point qbit-vault at a program of its own.

The helper is used only when it is safe. The first of the two paths that exists (a link counts as existing, even when its target is gone) decides; a second path is never used in place of an unsafe first one. The path is resolved and checked in **one walk from `/`**, the way the system resolves it, never resolved first and inspected afterwards (two reads someone could slip between):

- the walk keeps a real path with no link in it. A directory is entered only after its own mode and owner were read, and every entry is read inside a directory that was already checked: each directory on the way is owned by root and not writable by group or others;
- a symbolic link is read with `readlink`: an absolute target restarts at `/`, a relative one continues from the real directory the walk is in, and the target is walked before the rest of the path (more than 40 links is refused). A trailing slash (`real/`) or a `.` after a file is refused too, as the system does (`ENOTDIR`): a link target `real/` that names a file is not a helper. `..` is the parent of the **real** path, so `link/..` after a link to a directory means the parent of where the link points, and that directory is checked like any other;
- the entry the walk ends at is a regular file with an execute bit, owned by root (uid 0) and not writable by group or others.

Whoever can write any of those could replace the program, or repoint a link at a program of their own, and receive every value. A file that exists but fails a check is **not used**, and `QBIT_VAULT_PROMPT=helper` fails instead of falling back: `qbit-vault doctor` and the error say which file or directory is the problem (`helper <path> is not used: <reason>`). The check runs when qbit-vault picks its prompt backend (once per command), and what is started is the real path the walk ended at (not the path as written); every directory on it was root-only when it was read, so nobody else could have swapped a link or the file between the check and the start. `doctor` and the error texts still name the path as written. A path whose walk meets an unsafe directory but finds nothing installed counts as not installed, so the next path is looked at (a user-writable `/usr/local/libexec`, as Homebrew leaves it on macOS, raises no warning while nothing is there).

**Its environment is fixed.** The helper gets exactly `PATH=/usr/sbin:/usr/bin:/sbin:/bin` and `LANG=C.UTF-8`, nothing of the caller's: an agent that runs qbit-vault itself sets that environment, and `BASH_ENV`, `PATH`, `LD_PRELOAD` or `HOME` would otherwise decide what the helper executes. So the helper reads any setting of its own (which host to ask, an SSH key) from root-owned files, and a script helper's interpreter and every program it starts must be root-owned too.

**What the check cannot see.** A same-user agent with unprivileged user namespaces can look like uid 0 inside one (`unshare -r`), and a same-user process can trace or read the memory of a child of a process it started. Both are the class of `docs/THREAT_MODEL.md` R9 (arbitrary local code running as the user).

Install it, as root:

```sh
sudo install -d -o root -g root -m 0755 /usr/local/libexec/qbit-vault
sudo install -o root -g root -m 0755 ./my-prompt-helper /usr/local/libexec/qbit-vault/prompt-helper
qbit-vault doctor        # prompt: helper (/usr/local/libexec/qbit-vault/prompt-helper)
```

On macOS `/usr/local` is often owned by the Homebrew user; the check then names it, and the fix is to own it as root again or to keep the helper out of this setup.

## When it is chosen

`QBIT_VAULT_PROMPT` unset: the desktop dialog of the platform when there is one (unchanged), then the helper when it exists and is safe, then the terminal. `QBIT_VAULT_PROMPT=helper` forces it and fails when it is missing or unsafe (`prompt backend helper is unavailable: …`); on any other OS it fails with a message that says it is supported on Linux and macOS only. `QBIT_VAULT_PROMPT=tty` (or any other backend) never uses it.

## The request

qbit-vault starts the helper with **no arguments** and writes one JSON object, one line, to its stdin:

```json
{"v":1,"kind":"confirm","title":"QBit Vault","text":"Confirm\n\nRemove OLD_KEY (all projects)?","options":[],"default":0,"label":"Confirm","visible":false,"locale":"en"}
```

| Field | Meaning |
| --- | --- |
| `v` | Protocol version, `1`. A helper that does not know the version should exit `2`. |
| `kind` | `confirm` (yes/no), `choose` (pick one of `options`), `secret` (a value), `passphrase` (a passphrase). |
| `title` | The window title, always `QBit Vault`. |
| `text` | What to show: a heading, then the lines of the question (who asks, the secret name, the reason, where it is saved). Lines are separated by `\n`. **Already escaped**: control characters, bidi marks and invalid UTF-8 appear as visible escapes (`\x1b`, `\u202e`), so the text carries no terminal sequence and a requester cannot add a line of their own. Show it as plain text, never as markup, HTML or a shell command. |
| `options` | For `choose`, the options to offer, each one line and escaped; empty otherwise. |
| `default` | For `choose`, the index of the preselected option. |
| `label` | The text of the accept button (`Save`, `Confirm`, `Continue`), in the dialog's language. |
| `visible` | For `secret`: the value is a text field, shown while typed. `false` means mask it. Always `false` for `passphrase`. |
| `locale` | The language of the texts qbit-vault added (`en` or `es`). |

The request never holds a value, not even a part of one, and neither do the arguments or the environment. The environment is the fixed one above.

A passphrase that must be confirmed is asked **twice**, as two separate requests (the second says it is the confirmation); qbit-vault compares the two in constant time and asks again, at most three times, when they differ. The helper does not compare anything.

## The answer

| Exit status | Meaning | stdout |
| --- | --- | --- |
| `0` | `confirm`: yes. `choose`: an option. `secret`, `passphrase`: a value. | `choose`: the index of the option, from `0`, as digits and a newline (`1\n` is the second option); the digits `0`-`9` with no sign, no space and no leading zero (`0` itself is fine), then an optional single `\n` or `\r\n`; anything else (`" 1"`, `"01"`, `"1 "`), or an index outside `options`, is a failure. `secret`, `passphrase`: the typed value, then one newline, which is removed (for a `secret` surrounding whitespace is trimmed as everywhere; a passphrase keeps its spaces). At most 64 KiB of value plus 4 KiB of surrounding whitespace and the newline (the same bound as the terminal: the output is read up to 64 KiB + 4096 bytes); more is refused, never truncated. `confirm`: nothing. |
| `1` | `confirm`: no. Any other kind: the human cancelled. | ignored and wiped |
| anything else | The helper failed (cannot reach the human, unknown version, a crash). The question counts as not answered: `prompt backend unavailable`, with the helper and how it ended (see below). | ignored and wiped |

stderr is sent to nowhere (`/dev/null`): it is never kept, shown, logged or returned, so diagnostics written there are lost: a helper that needs a log writes its own (in a root-owned location), and never a value. A failing helper is still diagnosable without that output: the error is `prompt backend unavailable` (`errors.Is(err, ErrUnavailable)`) and says which helper failed, by the path as written, and how: `the prompt helper /usr/local/libexec/qbit-vault/prompt-helper failed (exit status 2)`, `… was killed` (by a signal), `… gave an answer that is not valid` (a `choose` answer that is not an index of `options`) or `cannot start the prompt helper …`. Nothing the helper wrote on stdout or stderr, and not the system's own text of a failed start, is ever in the message. A helper stopped by the timeout or the cancel keeps `No answer in time; nothing was saved.` or the cancelled refusal.

## Where a value travels

The value goes from the helper to qbit-vault on the helper's **stdout**, a private pipe between the two processes. It is never put on qbit-vault's stdout, stderr, `--json`, logs, audit or arguments, and the buffer is wiped after use. A helper must do its part: no value in its own logs, temp files, command lines, environment or a swap-able file; write it to stdout and nothing else. A helper that forwards the question to another machine (for example over `ssh`) carries the value back over that channel, so that channel must be authenticated and encrypted.

## Timeout and cancel

The helper runs under `QBIT_VAULT_PROMPT_TIMEOUT` (default 5 minutes, one question each) and under the cancel of the caller (an MCP client cancelling its call): when either ends, the helper process is killed and the call ends with `No answer in time; nothing was saved.` or the cancelled refusal. The helper runs in a process group of its own (on Linux and macOS) and the whole group is killed, so a child the helper started cannot outlive the question (the desktop dialogs get the same: a process group on Linux and macOS, a job object on Windows); and the call does not wait for the helper's stdout to close: it ends with the timeout (or the cancel) even if a child that escaped the group still holds the pipe, within a couple of seconds at most. A helper that opens something elsewhere (a window on another machine, a notification) should end it by itself in less time than the timeout, since being killed gives it no chance to clean up.

## What it does not cover

- **No form.** A capture of several secrets is asked one box at a time.
- **Recovery keys and pairing confirmation codes** (`remote …`) are not shown by the helper: `Show` never starts it, and they stay on the terminal of the command (with no terminal the command fails), because they must be read and kept, not answered.
- **Only four kinds** (`confirm`, `choose`, `secret`, `passphrase`) are ever sent. Any other kind of dialog (a form, a show screen, one added later) is refused before anything is started and fails like an unavailable helper; it is never turned into a yes/no request.
- **A same-user agent with a PTY** can still answer a question that reaches the terminal. The helper closes that only for the questions it receives, and only if it follows the requirement above (THREAT_MODEL R9). An agent running as root can replace the helper; it is outside the model (THREAT_MODEL, Out of scope).

## An example of the protocol

This only illustrates the protocol: it reads the request, asks through a function you have to write (`human_says`, which must follow the requirement above), and answers with the exit status and stdout the contract defines. It needs `jq`.

```sh
#!/bin/sh
# prompt-helper: protocol illustration, not a product.
set -u
req=$(cat)
field() { printf '%s' "$req" | jq -r "$1"; }
[ "$(field .v)" = "1" ] || exit 2

# human_says KIND TEXT VISIBLE [OPTION...]
#   Show TEXT (plain text) on the human's own machine, out of the model's reach,
#   and print the answer: nothing for yes, the typed value, or the option index.
#   Return 0 for an answer, 1 when the human declined or cancelled, 2 on failure.
human_says() { echo "write me" >&2; return 2; }

text=$(field .text)
case "$(field .kind)" in
confirm)
  human_says confirm "$text" false >/dev/null; rc=$?
  exit "$rc" ;;                      # 0 yes, 1 no, 2 failed
choose)
  # one option per line, in order
  options=$(field '.options[]')
  answer=$(printf '%s\n' "$options" | human_says choose "$text" false) || exit $(( $? == 1 ? 1 : 2 ))
  printf '%s\n' "$answer"             # the index, from 0
  exit 0 ;;
secret|passphrase)
  answer=$(human_says "$(field .kind)" "$text" "$(field .visible)") || exit $(( $? == 1 ? 1 : 2 ))
  printf '%s\n' "$answer"             # the value: stdout only
  exit 0 ;;
*) exit 2 ;;
esac
```

Test it without qbit-vault by piping a request into it and looking at the exit status; use a fake `human_says` and a value that is clearly a fixture.
