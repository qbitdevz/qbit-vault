#!/usr/bin/env bash
# Runs INSIDE the unlock-once container (e2e/unlock-once/Dockerfile), driven by
# e2e/unlock-once-test.sh:
#
#   unlock-once-scenario RELEASE [full|c11]
#
# RELEASE is a published release (v1.15.2, v1.15.1, v1.14.1). It is installed with
# its own install.sh from GitHub (checksum and Minisign signature verified), a
# throwaway passphrase vault is created, and real separate processes (`qbit-vault
# mcp` servers driven over stdio JSON-RPC by mcpcall, and terminal commands by
# termcall) need the master key while the fake zenity (fakezenity.py) logs every
# dialog and answers as scripted.
#   full  C1..C10 (what v1.15.2 must do: ONE unlock dialog per vault home)
#   c11   C11 only: the C1 burst, whose dialog count is REPORTED, not asserted
#         (an old release opens one dialog per process; that is the user's report)
#
# Safety: nothing is mounted from the host; the container has no desktop, no
# powershell.exe and no /mnt/c. Before any step that can open a dialog the scenario
# asserts that `qbit-vault doctor` reports zenity (the fake) as the prompt
# backend, and aborts the whole run otherwise. Passphrases and values are
# TESTSECRET_ fixtures and are never printed.
#
# Prints PASS or FAIL per check, `TABLE` rows (one per case) and "N passed, M failed".
set -uo pipefail

RELEASE=${1:?usage: unlock-once-scenario RELEASE [full|c11]}
MODE=${2:-full}
RELEASE_URL=${QBV_UNLOCK_RELEASE_URL:-https://github.com/qbitdevz/qbit-vault/releases/download}
F=/home/qbv/fake
PASSPHRASE=TESTSECRET_passphrase_unlockonce_5d2e
VALUE=TESTSECRET_value_unlockonce_91af
NAME=TESTSECRET_NAME
WRONG=${QBV_FAKE_WRONG_PASSPHRASE:?the image sets QBV_FAKE_WRONG_PASSPHRASE}
NOTICE='an unlock dialog is already open; answer it'
MSG_COOLDOWN='the user cancelled the unlock dialog; it will not open again for 60 seconds. Ask the user before retrying.'
MSG_DECLINED='the unlock dialog that was open was cancelled or not answered'
MSG_TIMEOUT='the unlock dialog that was open was not answered in time'
HOME_V=$HOME/.qbit-vault
RUN=$HOME_V/run
BIN=$HOME/.local/bin/qbit-vault
WORK=$(mktemp -d)
export PATH="$HOME/.local/bin:$PATH" TERM=dumb
mkdir -p -m 700 "$XDG_RUNTIME_DIR"
: >"$WORK/table"

PASSES=0
FAILS=0
pass() { PASSES=$((PASSES + 1)); printf 'PASS  %s\n' "$1"; }
fail() {
  FAILS=$((FAILS + 1))
  printf 'FAIL  %s\n' "$1"
  [[ -n "${2:-}" ]] && printf '      %s\n' "$2"
  return 0
}
note() { printf 'NOTE  %s\n' "$1"; }
step() { printf '\n== %s\n' "$1"; }
snippet() { printf '%s' "$1" | tr '\n' ' ' | cut -c1-400; }
eq() { if [[ "$2" == "$3" ]]; then pass "$1"; else fail "$1" "got [$(snippet "$2")], want [$(snippet "$3")]"; fi; }
abort() {
  printf 'ABORT %s\n' "$1"
  printf '\n%d passed, %d failed\n' "$PASSES" "$((FAILS + 1))"
  exit 1
}
# wait_for SECONDS CMD...: poll CMD until it succeeds, false after SECONDS.
wait_for() {
  local end=$((SECONDS + $1))
  shift
  until "$@"; do
    ((SECONDS >= end)) && return 1
    sleep 0.05
  done
}

# ---- the machine is safe ------------------------------------------------------
# guard_backend: the fake zenity is the only dialog program this process can reach,
# and `qbit-vault doctor` says so. Called before every step that can open a dialog.
guard_backend() {
  local d
  [[ -z ${QBIT_VAULT_PROMPT:-} ]] || abort "QBIT_VAULT_PROMPT is set in the environment ($QBIT_VAULT_PROMPT)"
  grep -q 'A fake zenity' /usr/local/bin/zenity 2>/dev/null || abort "/usr/local/bin/zenity is not the fake"
  [[ ! -e /mnt/c && ! -e /usr/bin/zenity && ! -e /usr/bin/kdialog && -z ${WSL_DISTRO_NAME:-} ]] || abort "a real dialog program or a Windows mount exists"
  d=$(env -u QBIT_VAULT_PROMPT qbit-vault doctor 2>&1 </dev/null)
  grep -Eq '^ok +prompt +zenity$' <<<"$d" || abort "doctor does not report the fake zenity as the prompt backend: $(snippet "$d")"
}

# ---- the fake dialog: scripts and what it logged -------------------------------
fz_reset() {
  wait_for 10 no_dialog_process || note "a dialog process is still running at reset"
  : >"$F/log"
  : >"$F/queue"
  rm -f "$F"/default "$F"/done.*
}
fz_queue() { printf '%s\n' "$@" >>"$F/queue"; }
no_dialog_process() { ! pgrep -f '/usr/local/bin/zenity' >/dev/null; }
dlg_opens() { jq -s '[.[]|select(.ev=="open")]|length' "$F/log" 2>/dev/null || echo -1; }
dlg_open_n() { [[ $(dlg_opens) -ge $1 ]]; }
# first_close: the time (µs) of the first close; dlg_pid N: the qbit-vault pid that opened dialog N (1-based, by time)
first_close() { jq -s '[.[]|select(.ev=="close")|.t]|min // 0' "$F/log"; }
dlg_parent() { jq -s --argjson n "$1" '[.[]|select(.ev=="open")]|sort_by(.t)|.[$n-1].ppid // 0' "$F/log"; }
dlg_pid() { jq -s --argjson n "$1" '[.[]|select(.ev=="open")]|sort_by(.t)|.[$n-1].pid // 0' "$F/log"; }
dlg_overlaps() {
  jq -s '([.[]|select(.ev=="open")]|sort_by(.t)) as $o
    | ([.[]|select(.ev=="close")]|map({key:(.id|tostring),value:.t})|from_entries) as $c
    | [range(1;($o|length)) as $i | select(($c[($o[$i-1].id|tostring)] // 1e30) > $o[$i].t) | $o[$i].id] | length' "$F/log"
}
dlg_unclosed() {
  jq -s '([.[]|select(.ev=="close")|.id]) as $c | [.[]|select(.ev=="open")|select(.id as $i|$c|index($i)|not)]|length' "$F/log"
}
dlg_all_closed() { [[ $(dlg_unclosed) -eq 0 ]]; }
dlg_unscripted() { jq -s '[.[]|select(.ev=="open")|select(.action|test("unscripted"))]|length' "$F/log"; }
dlg_results() { jq -rs '[.[]|select(.ev=="close")|.result]|join(",")' "$F/log"; }
# dlg_check LABEL COUNT: the dialogs of the case. COUNT dialogs opened, all asking for the passphrase,
# never two open at once, none left open, none that was not scripted, every scripted one shown.
dlg_check() {
  local n
  wait_for 5 dlg_all_closed || true # the monitor of a killed dialog logs a moment after
  n=$(dlg_opens)
  eq "$1: $2 unlock dialog(s) shown" "$n" "$2"
  eq "$1: every dialog asked for the passphrase (a hidden entry)" "$(jq -s '[.[]|select(.ev=="open")|select(.kind=="entry" and .hidden)]|length' "$F/log")" "$n"
  if [[ -n ${3:-} ]]; then
    eq "$1: exactly $3 overlap: the orphan of the killed holder was open when the next dialog opened" "$(dlg_overlaps)" "$3"
  else
    eq "$1: never two dialogs open at once" "$(dlg_overlaps)" 0
  fi
  eq "$1: no dialog left open" "$(dlg_unclosed)" 0
  eq "$1: no unscripted dialog" "$(dlg_unscripted)" 0
  eq "$1: every scripted dialog was shown" "$(grep -c . "$F/queue")" 0
  DLGS=$n
}

# ---- the callers: real separate processes ----------------------------------------
# mcp_start TAG [ENV=VAL...]: a `qbit-vault mcp` server that calls secret_list once $R/go exists.
mcp_start() {
  local tag=$1
  shift
  env "$@" mcpcall --timeout 50 --tag "$tag" --tool secret_list --ready-file "$R/$tag.ready" --start-file "$R/go" \
    --pid-file "$R/$tag.pid" -- qbit-vault mcp >"$R/$tag.json" 2>"$R/$tag.mcperr" &
}
# term_start TAG CMD...: a command at the terminal, stdin on /dev/null.
term_start() {
  local tag=$1
  shift
  termcall --dir "$R" --tag "$tag" --timeout 50 -- "$@" &
}
ready() { [[ -e $R/$1.ready ]]; }
go() { : >"$R/go"; }
release() { RELEASED=$(($(date +%s%N) / 1000)); : >"$R/rel"; }
settle() { sleep "${1:-1.5}"; }
notices_ge() { [[ $(for t in t1 t2 u; do has_notice "$t" && echo x; done | wc -l) -ge $1 ]]; }
has_notice() { grep -qF "$NOTICE" "$R/$1.err" 2>/dev/null; }
mcp_state() { local s; s=$(jq -r '.state // empty' "$R/$1.json" 2>/dev/null); echo "${s:-none}"; }
mcp_body() { jq -c '.result.content[0].text|fromjson' "$R/$1.json" 2>/dev/null; }
mcp_ok() { mcp_body "$1" | jq -r '.ok' 2>/dev/null; }
mcp_msg() { mcp_body "$1" | jq -r '.refusal.message // ""' 2>/dev/null; }
mcp_type() { mcp_body "$1" | jq -r '.refusal.type // ""' 2>/dev/null; }
mcp_call_us() { jq -r '.t_call' "$R/$1.json"; }
mcp_done_us() { jq -r '.t_done' "$R/$1.json"; }
mcp_pid() { cat "$R/$1.pid" 2>/dev/null; }
term_rc() { local s; s=$(jq -r '.rc // empty' "$R/$1.json" 2>/dev/null); echo "${s:-none}"; }
term_state() { local s; s=$(jq -r '.state // empty' "$R/$1.json" 2>/dev/null); echo "${s:-none}"; }
term_err() { cat "$R/$1.err" 2>/dev/null; }
term_out() { cat "$R/$1.out" 2>/dev/null; }
term_pid() { cat "$R/$1.pid" 2>/dev/null; }
term_start_us() { jq -r '.t_start' "$R/$1.json"; }
term_done_us() { jq -r '.t_done' "$R/$1.json"; }
# mcp_short TAG / term_short TAG: one word for what a caller got (the table).
mcp_short() {
  local st
  st=$(mcp_state "$1")
  [[ $st == answered ]] || { printf 'mcp:%s' "$st"; return; }
  [[ $(mcp_ok "$1") == true ]] && { printf 'mcp:ok'; return; }
  case "$(mcp_msg "$1")" in
  "$MSG_COOLDOWN") printf 'mcp:vault_locked(cooldown)' ;;
  "$MSG_DECLINED") printf 'mcp:vault_locked(declined)' ;;
  "$MSG_TIMEOUT") printf 'mcp:vault_locked(timeout)' ;;
  "vault is locked") printf 'mcp:vault_locked' ;;
  *) printf 'mcp:%s(%s)' "$(mcp_type "$1")" "$(mcp_msg "$1" | cut -c1-40)" ;;
  esac
}
term_short() { printf 'term:%s/rc%s' "$(term_state "$1")" "$(term_rc "$1")"; }
# all_answered TAG...: every caller ended on its own, inside its bound (nothing hangs).
all_answered() {
  local t
  for t in "$@"; do
    if [[ -e $R/$t.ready || -e $R/$t.mcperr ]]; then
      eq "$CASE: $t (mcp) got an answer, not a hang" "$(mcp_state "$t")" answered
    else
      eq "$CASE: $t (terminal) exited on its own, not by timeout" "$(term_state "$t")" exited
    fi
  done
}
# expect_mcp_ok TAG...: each MCP call listed the secret.
expect_mcp_ok() {
  local t
  for t in "$@"; do
    eq "$CASE: $t secret_list ok" "$(mcp_ok "$t")" true
    grep -qF "$NAME" <<<"$(mcp_body "$t")" && pass "$CASE: $t sees $NAME" || fail "$CASE: $t sees $NAME" "$(snippet "$(mcp_body "$t")")"
  done
}
# after_release TAG...: each caller was answered within 10 s of the dialog being answered (nobody waits on).
after_release() {
  local t d
  for t in "$@"; do
    if [[ -e $R/$t.ready ]]; then d=$(mcp_done_us "$t"); else d=$(term_done_us "$t"); fi
    [[ $((d - RELEASED)) -le 10000000 ]] && pass "$CASE: $t ended $(((d - RELEASED) / 1000)) ms after the dialog was answered" || fail "$CASE: $t ended within 10 s of the answer" "$(((d - RELEASED) / 1000)) ms"
  done
}
# before_close TAG...: the call began before the dialog was first closed, so it really was concurrent.
before_close() {
  local t c s
  c=$(first_close)
  for t in "$@"; do
    if [[ -e $R/$t.ready ]]; then s=$(mcp_call_us "$t"); else s=$(term_start_us "$t"); fi
    [[ $s -lt $c ]] && pass "$CASE: $t started its call while the dialog was open" || fail "$CASE: $t started its call while the dialog was open" "call at $s, dialog closed at $c"
  done
}

# ---- one case -------------------------------------------------------------------
# audit_mark / audit_new: the audit lines a case added (time dropped), as "event name layer by detail".
audit_mark() { AUDIT0=$(qbit-vault audit --tail 5000 2>/dev/null </dev/null | wc -l); }
audit_new() { qbit-vault audit --tail 5000 2>/dev/null </dev/null | tail -n +$((AUDIT0 + 1)) | cut -d' ' -f2-; }
audit_eq() { eq "$CASE: audit has $2 $1 event(s) from this case" "$(audit_count "$1")" "$2"; }
audit_le() { [[ $(audit_count "$1") -le $2 ]] && pass "$CASE: audit has at most $2 $1 event(s) from this case ($(audit_count "$1"))" || fail "$CASE: audit has at most $2 $1 event(s)" "$(audit_count "$1")"; }
audit_count() { audit_new | awk -v e="$1" '$1 == e' | wc -l; }
# lock_check LABEL: <run>/<id>.unlocking exists, is empty and 0600, and is the same file (inode) as when the first
# gate created it: never removed and recreated, never written. LOCK_INODE is set at the end of C1.
lock_check() {
  local lk=$RUN/$VAULT_ID.unlocking
  [[ -n ${LOCK_INODE:-} ]] || return 0
  eq "$1: the lock file exists, is empty and 0600" "$(stat -c '%s %a' "$lk" 2>/dev/null)" "0 600"
  eq "$1: the lock file is the same inode (never removed or recreated)" "$(stat -c %i "$lk" 2>/dev/null)" "$LOCK_INODE"
}
begin_case() {
  CASE=$1
  R=$WORK/$1
  mkdir -p "$R"
  step "$1: $2"
  lock_check "$1 (before)"
  guard_backend
  qbit-vault lock >/dev/null 2>&1
  wait_for 10 no_dialog_process || true
  find "$RUN" "$XDG_RUNTIME_DIR" \( -name '*.cancelled' -o -name '*.unlock-outcome' \) -type f -delete 2>/dev/null
  fz_reset
  audit_mark
  T0=$SECONDS
  RELEASED=0
}
end_case() { # end_case CASE-LIMIT-SECONDS ROW
  local limit=$1 row=$2
  printf '      audit: %s\n' "$(audit_new | awk '{printf "%s%s", sep, $1 ($5 != "" ? "(" $5 ")" : ""); sep=", "}')"
  eq "$CASE: finished inside ${limit}s" "$(((SECONDS - T0) <= limit ? 1 : 0))" 1
  wait_for 10 no_stragglers && pass "$CASE: no process left behind" || fail "$CASE: no process left behind" "$(pgrep -a -f 'qbit-vault|/usr/local/bin/zenity|mcpcall|termcall' | tr '\n' ';' | cut -c1-300)"
  printf 'TABLE|%s|%s|%s|%s|%s\n' "$CASE" "$RELEASE" "${DLGS:-?}" "$row" "$(dlg_results)" | tee -a "$WORK/table" >/dev/null
  printf '      %s: dialogs=%s results=[%s] %s (%ss)\n' "$CASE" "${DLGS:-?}" "$(dlg_results)" "$row" "$((SECONDS - T0))"
  DLGS=
}
no_stragglers() { ! pgrep -f 'qbit-vault (mcp|list|unlock)|/usr/local/bin/zenity|mcpcall|termcall' >/dev/null; }

# ---- install and the vault --------------------------------------------------------
setup() {
  local d
  step "install $RELEASE with its own install.sh"
  [[ -z ${QBIT_VAULT_PROMPT:-} ]] || abort "QBIT_VAULT_PROMPT is set"
  if ! curl -fsSL --max-time 120 --retry 2 "$RELEASE_URL/$RELEASE/install.sh" -o "$WORK/install.sh" 2>"$WORK/curl.err"; then
    abort "download the install.sh of $RELEASE: $(snippet "$(cat "$WORK/curl.err")")"
  fi
  QBIT_VAULT_VERSION=$RELEASE QBIT_VAULT_INSTALL_DIR=$HOME/.local/bin QBIT_VAULT_RELEASE_URL=$RELEASE_URL PATH=/opt/minisign:$PATH \
    timeout 300 sh "$WORK/install.sh" >"$WORK/install.out" 2>"$WORK/install.err" </dev/null || abort "install.sh of $RELEASE failed: $(snippet "$(cat "$WORK/install.err")")"
  pass "install.sh of $RELEASE exits 0"
  grep -qF 'signature verified' "$WORK/install.err" "$WORK/install.out" && pass "install.sh verified the Minisign signature of checksums.txt" || note "install.sh did not report a signature check"
  d=$(qbit-vault version 2>&1 </dev/null)
  grep -qF "qbit-vault $RELEASE " <<<"$d" && pass "the installed binary is $RELEASE ($d)" || abort "the installed binary is not $RELEASE: $d"

  step "a throwaway passphrase vault (the fake zenity answers; QBIT_VAULT_PROMPT=zenity only for these two commands)"
  [[ ! -e /mnt/c && ! -e /usr/bin/zenity && -z ${WSL_DISTRO_NAME:-} ]] || abort "a real dialog program or a Windows mount exists"
  grep -q 'A fake zenity' /usr/local/bin/zenity || abort "/usr/local/bin/zenity is not the fake"
  printf '%s\n' "$PASSPHRASE" >"$F/passphrase"
  chmod 600 "$F/passphrase"
  fz_reset
  fz_queue 'do=answer' 'do=answer'
  QBIT_VAULT_PROMPT=zenity timeout 60 qbit-vault init --passphrase >"$WORK/init.out" 2>"$WORK/init.err" </dev/null
  eq "init --passphrase exits 0" "$?" 0
  guard_backend
  pass "doctor reports the fake zenity as the prompt backend"
  printf '%s' "$VALUE" | QBIT_VAULT_PROMPT=zenity timeout 60 qbit-vault set "$NAME" --global --stdin >"$WORK/set.out" 2>"$WORK/set.err"
  eq "set $NAME exits 0" "$?" 0
  VAULT_ID=$(jq -r '.vault_id' "$HOME_V/state.json")
  [[ -n $VAULT_ID && $VAULT_ID != null ]] && pass "vault id $VAULT_ID" || abort "no vault id in state.json"
  fz_reset
}

# ---- cases ----------------------------------------------------------------------
# burst N: N MCP servers call secret_list at the same moment; the dialog is held open
# until $R/rel and answered then. Leaves the tags m1..mN.
burst() {
  local n=$1 i tags=()
  for ((i = 1; i <= n; i++)); do
    mcp_start "m$i"
    tags+=("m$i")
  done
  for i in "${tags[@]}"; do wait_for 20 ready "$i" || fail "$CASE: $i is ready"; done
  go
  BURST_TAGS=("${tags[@]}")
}

case_c1() {
  begin_case C1 "4 MCP servers at once, the user answers: 1 dialog, all 4 calls succeed"
  fz_queue "wait=$R/rel,do=answer"
  burst 4
  wait_for 20 dlg_open_n 1 || fail "C1: a dialog opened"
  settle
  eq "C1: while the first dialog is open, still 1 dialog" "$(dlg_opens)" 1
  release
  wait
  all_answered m1 m2 m3 m4
  expect_mcp_ok m1 m2 m3 m4
  dlg_check C1 1
  before_close m1 m2 m3 m4
  after_release m1 m2 m3 m4
  local o=""
  for t in m1 m2 m3 m4; do o+="$(mcp_short $t) "; done
  # the key is cached now: a fifth process opens nothing
  guard_backend
  timeout 30 qbit-vault list >"$R/after.out" 2>"$R/after.err" </dev/null
  eq "C1: afterwards a terminal list works from the cache (rc)" "$?" 0
  eq "C1: ... and opens no dialog" "$(dlg_opens)" 1
  audit_eq unlock 1
  audit_eq refusal 0
  # the first gate created the lock file; from here every case checks that it is the same file
  LOCK_INODE=$(stat -c %i "$RUN/$VAULT_ID.unlocking" 2>/dev/null)
  [[ -n $LOCK_INODE ]] && pass "C1: the first gate created <run>/<id>.unlocking (inode $LOCK_INODE)" || fail "C1: the first gate created <run>/<id>.unlocking"
  lock_check C1
  end_case 90 "$o"
}

# case_c2 ORDER: who opens the dialog. mcp: the MCP servers call first and the commands follow at once;
# list: a `list` at the terminal opens it and the rest arrive while it is open; unlock: `unlock` does.
# Whoever it is (the log says), every other process must wait and open nothing.
case_c2() {
  local order=$1
  begin_case "C2-$order" "2 MCP + 2 commands + unlock at once ($order opens the dialog): 1 dialog, waiters tell the user, unlock exits 0 'vault unlocked until'"
  CASE=C2-$order
  fz_queue "wait=$R/rel,do=answer"
  mcp_start m1
  mcp_start m2
  wait_for 20 ready m1 && wait_for 20 ready m2 || fail "$CASE: mcp servers are ready"
  case $order in
  mcp) # the MCP calls go first; the three commands start right after, all at once
    go
    term_start t1 qbit-vault list
    term_start t2 qbit-vault list
    term_start u qbit-vault unlock
    ;;
  list) # a `list` at the terminal opens the dialog; the others arrive while it is open, all at once
    term_start t1 qbit-vault list
    wait_for 20 dlg_open_n 1 || fail "$CASE: the first command opened the dialog"
    go
    term_start t2 qbit-vault list
    term_start u qbit-vault unlock
    ;;
  unlock) # `unlock` opens the dialog; the others arrive while it is open, all at once
    term_start u qbit-vault unlock
    wait_for 20 dlg_open_n 1 || fail "$CASE: unlock opened the dialog"
    go
    term_start t1 qbit-vault list
    term_start t2 qbit-vault list
    ;;
  esac
  wait_for 20 dlg_open_n 1 || fail "$CASE: a dialog opened"
  # whoever got the dialog first is the holder; every other terminal process says it waits
  local holder want=0 t
  sleep 0.3
  holder=$(dlg_parent 1)
  for t in t1 t2 u; do
    [[ $(term_pid $t) == "$holder" ]] || want=$((want + 1))
  done
  local who=an-mcp-server
  for t in t1 t2 u; do [[ $(term_pid $t) == "$holder" ]] && who="the terminal command $t"; done
  note "$CASE: the dialog was opened by $who"
  case $order in
  list) eq "$CASE: the dialog is the one of the first command (list)" "$holder" "$(term_pid t1)" ;;
  unlock) eq "$CASE: the dialog is the one of the first command (unlock)" "$holder" "$(term_pid u)" ;;
  esac
  wait_for 20 notices_ge "$want" || fail "$CASE: the waiting terminal processes printed the notice"
  settle
  eq "$CASE: while the dialog is open, still 1 dialog" "$(dlg_opens)" 1
  release
  wait
  all_answered m1 m2 t1 t2 u
  expect_mcp_ok m1 m2
  for t in t1 t2 u; do
    eq "$CASE: $t exit code" "$(term_rc $t)" 0
    if [[ $(term_pid $t) == "$holder" ]]; then
      eq "$CASE: $t (the holder of the dialog) printed no notice" "$(term_err $t)" ""
    else
      eq "$CASE: $t (a waiter) printed the notice on stderr" "$(term_err $t)" "$NOTICE"
    fi
  done
  grep -qF "$NAME" <<<"$(term_out t1)" && grep -qF "$NAME" <<<"$(term_out t2)" && pass "$CASE: both list commands printed $NAME" || fail "$CASE: both list commands printed $NAME"
  grep -Eq '^vault unlocked until [0-9T:Z-]+$' <<<"$(term_out u)" && pass "$CASE: unlock printed 'vault unlocked until <time>'" || fail "$CASE: unlock printed 'vault unlocked until <time>'" "$(snippet "$(term_out u)")"
  eq "$CASE: terminal processes that waited (printed the notice)" "$(for t in t1 t2 u; do has_notice $t && echo x; done | wc -l)" "$want"
  dlg_check "$CASE" 1
  before_close m1 m2 t1 t2 u
  after_release m1 m2 t1 t2 u
  audit_le unlock 1
  audit_eq refusal 0
  end_case 90 "$(mcp_short m1) $(mcp_short m2) $(term_short t1) $(term_short t2) $(term_short u)(unlock,$(term_out u | cut -c1-20))"
}

case_c3() {
  begin_case C3 "already unlocked: 0 dialogs; after lock, C1 again: 1 dialog"
  # unlock once through a command, then ask while the cache is valid
  fz_queue 'do=answer'
  timeout 60 qbit-vault unlock >"$R/pre.out" 2>"$R/pre.err" </dev/null
  eq "C3: unlock (setup of the case) exits 0" "$?" 0
  fz_reset
  burst 4
  term_start t1 qbit-vault list
  wait
  all_answered m1 m2 m3 m4 t1
  expect_mcp_ok m1 m2 m3 m4
  eq "C3: list exit code" "$(term_rc t1)" 0
  eq "C3: list printed nothing on stderr" "$(term_err t1)" ""
  dlg_check C3-unlocked 0
  local o="unlocked: "
  for t in m1 m2 m3 m4; do o+="$(mcp_short $t) "; done
  o+="$(term_short t1)"
  printf 'TABLE|%s|%s|%s|%s|%s\n' "C3a" "$RELEASE" 0 "$o" "-" >>"$WORK/table"
  qbit-vault lock >"$R/lock.out" 2>"$R/lock.err" </dev/null
  eq "C3: lock exits 0 and says so" "$? $(cat "$R/lock.out")" "0 vault locked: the cached master key was removed"
  R=$WORK/C3b
  mkdir -p "$R"
  fz_reset
  fz_queue "wait=$R/rel,do=answer"
  burst 4
  wait_for 20 dlg_open_n 1 || fail "C3: a dialog opened after lock"
  settle
  release
  wait
  all_answered m1 m2 m3 m4
  expect_mcp_ok m1 m2 m3 m4
  dlg_check C3-after-lock 1
  audit_eq unlock 1
  audit_eq refusal 0
  o="after lock: "
  for t in m1 m2 m3 m4; do o+="$(mcp_short $t) "; done
  end_case 120 "$o"
}

case_c4() {
  begin_case C4 "agent dialog cancelled, agent waiters: 1 dialog, cooldown refusals, no new dialog in the cooldown; a terminal command asks"
  fz_queue "wait=$R/rel,do=cancel"
  burst 3
  wait_for 20 dlg_open_n 1 || fail "C4: a dialog opened"
  settle
  release
  wait
  all_answered m1 m2 m3
  local cd=0 lk=0 t
  for t in m1 m2 m3; do
    eq "$CASE: $t refused with vault_locked" "$(mcp_type $t)" vault_locked
    [[ $(mcp_ok $t) == false ]] || fail "$CASE: $t ok is false"
    [[ $(mcp_msg $t) == "$MSG_COOLDOWN" ]] && cd=$((cd + 1))
    [[ $(mcp_msg $t) == "vault is locked" ]] && lk=$((lk + 1))
  done
  eq "C4: waiters got the 60-second cooldown message" "$cd" 2
  eq "C4: the caller whose dialog it was got plain vault_locked 'vault is locked'" "$lk" 1
  dlg_check C4 1
  local o="" first
  for t in m1 m2 m3; do o+="$(mcp_short $t) "; done
  # a new agent call inside the cooldown opens no dialog
  R=$WORK/C4b
  CASE=C4b
  mkdir -p "$R"
  burst 1
  wait
  all_answered m1
  eq "C4b: a new agent call in the cooldown gets vault_locked" "$(mcp_type m1)" vault_locked
  eq "C4b: ... with the cooldown message" "$(mcp_msg m1)" "$MSG_COOLDOWN"
  eq "C4b: ... and opened no dialog" "$(dlg_opens)" 1
  o+="| in cooldown: $(mcp_short m1) "
  # a command at the terminal does ask
  R=$WORK/C4c
  CASE=C4c
  mkdir -p "$R"
  fz_queue 'do=answer'
  term_start t1 qbit-vault list
  wait
  all_answered t1
  eq "C4c: a terminal command asks inside the cooldown (2nd dialog)" "$(dlg_opens)" 2
  eq "C4c: ... and succeeds" "$(term_rc t1)" 0
  eq "C4c: ... with no notice (nothing was open)" "$(term_err t1)" ""
  o+="| terminal: $(term_short t1)"
  # the unlock ended the cooldown
  R=$WORK/C4d
  CASE=C4d
  mkdir -p "$R"
  burst 1
  wait
  all_answered m1
  eq "C4d: after the terminal unlock an agent call works" "$(mcp_ok m1)" true
  eq "C4d: ... with no dialog" "$(dlg_opens)" 2
  audit_eq refusal 4
  audit_eq unlock 0
  CASE=C4
  DLGS=2
  dlg_check C4-total 2
  end_case 120 "$o"
}

case_c5() {
  begin_case C5 "terminal unlock cancelled, agent waiter + terminal waiter: 1 dialog; agent 'cancelled or not answered', terminal 'cancelled' exit 1"
  fz_queue "wait=$R/rel,do=cancel"
  term_start h qbit-vault unlock
  wait_for 20 dlg_open_n 1 || fail "C5: the unlock dialog opened"
  mcp_start m1
  wait_for 20 ready m1 || fail "C5: mcp server ready"
  go
  term_start w qbit-vault list
  wait_for 20 has_notice w || fail "C5: the terminal waiter printed the notice"
  settle
  release
  wait
  all_answered h m1 w
  eq "C5: the holder (unlock) exit code" "$(term_rc h)" 1
  eq "C5: the holder says cancelled" "$(term_err h)" "error: cancelled"
  eq "C5: the agent waiter got vault_locked" "$(mcp_type m1)" vault_locked
  eq "C5: ... 'the unlock dialog that was open was cancelled or not answered'" "$(mcp_msg m1)" "$MSG_DECLINED"
  eq "C5: ... and no 60-second promise" "$(grep -c '60 seconds' <<<"$(mcp_body m1)")" 0
  eq "C5: the terminal waiter exit code" "$(term_rc w)" 1
  eq "C5: the terminal waiter stderr" "$(term_err w)" "$NOTICE
error: cancelled"
  dlg_check C5 1
  local row="unlock:$(term_short h) agent:$(mcp_short m1) terminal:$(term_short w)"
  # a terminal cancel starts no cooldown: the next agent call opens its own dialog
  R=$WORK/C5b
  mkdir -p "$R"
  fz_queue 'do=answer'
  burst 1
  wait
  all_answered m1
  eq "C5: no cooldown after a terminal cancel: the next agent call asks (2nd dialog)" "$(dlg_opens)" 2
  eq "C5: ... and succeeds" "$(mcp_ok m1)" true
  audit_eq refusal 1
  audit_eq unlock 1
  DLGS=2
  end_case 90 "$row; next agent call: asked, ok"
}

case_c6() {
  begin_case C6 "dialog never answered, short QBIT_VAULT_PROMPT_TIMEOUT: waiters end within the bound; agent 'not answered in time'"
  # a: the holder's own wait is long (60s), the waiters' is the minimum (10s), so they give up with the dialog still open
  fz_queue "wait=$R/rel,do=cancel"
  term_start h env QBIT_VAULT_PROMPT_TIMEOUT=60s qbit-vault unlock
  wait_for 20 dlg_open_n 1 || fail "C6: the unlock dialog opened"
  mcp_start m1 QBIT_VAULT_PROMPT_TIMEOUT=10s
  wait_for 20 ready m1 || fail "C6: mcp server ready"
  go
  term_start w env QBIT_VAULT_PROMPT_TIMEOUT=10s qbit-vault list
  wait_for 40 test -e "$R/w.json" || fail "C6: the terminal waiter ended"
  wait_for 40 test -s "$R/m1.json" || fail "C6: the agent waiter ended"
  eq "C6: still 1 dialog while the waiters gave up" "$(dlg_opens)" 1
  # (the holder still has its dialog open: release it)
  release
  wait
  all_answered h m1 w
  eq "C6: the agent waiter got vault_locked" "$(mcp_type m1)" vault_locked
  eq "C6: ... 'the unlock dialog that was open was not answered in time'" "$(mcp_msg m1)" "$MSG_TIMEOUT"
  local dur
  dur=$((($(mcp_done_us m1) - $(mcp_call_us m1)) / 1000))
  [[ $dur -ge 9000 && $dur -le 16000 ]] && pass "C6: the agent waiter ended after ${dur} ms, within the 10 s bound" || fail "C6: the agent waiter ended within the 10 s bound" "${dur} ms"
  eq "C6: the terminal waiter exit code" "$(term_rc w)" 1
  grep -qF "$NOTICE" <<<"$(term_err w)" && grep -q 'error: ' <<<"$(term_err w)" && pass "C6: the terminal waiter printed the notice and an error: $(term_err w | tail -n 1)" || fail "C6: the terminal waiter message" "$(snippet "$(term_err w)")"
  dur=$((($(term_done_us w) - $(term_start_us w)) / 1000))
  [[ $dur -ge 9000 && $dur -le 16000 ]] && pass "C6: the terminal waiter ended after ${dur} ms, within the 10 s bound" || fail "C6: the terminal waiter ended within the 10 s bound" "${dur} ms"
  eq "C6: the holder exit code (cancelled when released)" "$(term_rc h)" 1
  dlg_check C6 1
  local o="a: holder:$(term_short h) agent:$(mcp_short m1) terminal:$(term_short w)"
  # b: the same short timeout for everyone and a dialog that nobody answers: the dialog is killed at the
  # prompt timeout, the waiters that started after it end within the bound too
  R=$WORK/C6b
  mkdir -p "$R"
  fz_reset
  fz_queue 'do=hang'
  term_start h env QBIT_VAULT_PROMPT_TIMEOUT=10s qbit-vault unlock
  wait_for 20 dlg_open_n 1 || fail "C6b: the unlock dialog opened"
  mcp_start m1 QBIT_VAULT_PROMPT_TIMEOUT=10s
  wait_for 20 ready m1 || fail "C6b: mcp server ready"
  go
  term_start w env QBIT_VAULT_PROMPT_TIMEOUT=10s qbit-vault list
  wait
  all_answered h m1 w
  dlg_check C6b 1
  eq "C6b: the unanswered dialog was closed by the prompt timeout (killed)" "$(dlg_results)" killed
  eq "C6b: the holder exit code" "$(term_rc h)" 1
  eq "C6b: the agent waiter got vault_locked" "$(mcp_type m1)" vault_locked
  eq "C6b: ... 'cancelled or not answered' (the dialog it waited for ended unanswered)" "$(mcp_msg m1)" "$MSG_DECLINED"
  eq "C6b: the terminal waiter exit code" "$(term_rc w)" 1
  audit_eq refusal 2
  audit_eq unlock 0
  dur=$((($(term_done_us w) - $(term_start_us w)) / 1000))
  [[ $dur -le 16000 ]] && pass "C6b: the terminal waiter ended after ${dur} ms, within the bound" || fail "C6b: the terminal waiter ended within the bound" "${dur} ms"
  o+=" | b: holder:$(term_short h) agent:$(mcp_short m1) terminal:$(term_short w)($(term_err w | tail -n 1))"
  DLGS=2
  end_case 150 "$o"
}

case_c7() {
  begin_case C7 "holder SIGKILLed with its dialog open: the lock is released; one waiter opens the next dialog; sequential; nobody hangs"
  fz_queue 'do=hang' 'do=answer'
  mcp_start h
  wait_for 20 ready h || fail "C7: holder ready"
  go
  wait_for 20 dlg_open_n 1 || fail "C7: the holder's dialog opened"
  mcp_start w1
  wait_for 20 ready w1 || fail "C7: waiter ready"
  term_start w2 qbit-vault list
  wait_for 20 has_notice w2 || fail "C7: the terminal waiter printed the notice"
  settle
  local hpid dpid
  hpid=$(mcp_pid h)
  dpid=$(dlg_pid 1)
  eq "C7: the dialog belongs to the holder" "$(dlg_parent 1)" "$hpid"
  kill -9 "$hpid"
  # the holder is dead but its dialog (the zenity child) is NOT killed: it stays open, an orphan, as a real one would.
  # A waiter must take the lock and open the next dialog while the orphan is alive: the lock descriptor did not leak into it.
  wait_for 20 dlg_open_n 2 || fail "C7: a waiter opened the next dialog after the holder died"
  [[ -d /proc/$dpid ]] && ! grep -q '^State:.Z' "/proc/$dpid/status" && pass "C7: the orphaned dialog (pid $dpid) was still open when the waiter took the lock" || fail "C7: the orphaned dialog was still open when the waiter took the lock"
  kill -TERM "$dpid" 2>/dev/null # now clean the orphan up
  wait
  all_answered w1 w2
  eq "C7: the holder's caller saw its server die (eof), no hang" "$(mcp_state h)" eof
  eq "C7: waiter w1 (agent) ok" "$(mcp_ok w1)" true
  eq "C7: waiter w2 (terminal) exit code" "$(term_rc w2)" 0
  local next
  next=$(dlg_parent 2)
  if [[ $next == "$(mcp_pid w1)" || $next == "$(term_pid w2)" ]]; then pass "C7: the second dialog was opened by one waiter (pid $next), not by the dead holder"; else fail "C7: the second dialog was opened by a waiter" "pid $next"; fi
  # the orphan was open while the second dialog was: exactly that one overlap is expected
  dlg_check C7 2 1
  audit_eq refusal 0
  audit_le unlock 1
  end_case 90 "holder:$(mcp_short h) agent:$(mcp_short w1) terminal:$(term_short w2)"
}

case_c8() {
  begin_case C8 "wrong passphrase at the holder: the waiter asks for itself; ends unlocked"
  fz_queue "wait=$R/rel,do=wrong" 'do=answer'
  mcp_start h
  wait_for 20 ready h || fail "C8: holder ready"
  go
  wait_for 20 dlg_open_n 1 || fail "C8: the holder's dialog opened"
  mcp_start w1
  wait_for 20 ready w1 || fail "C8: waiter ready"
  term_start w2 qbit-vault list
  wait_for 20 has_notice w2 || fail "C8: the terminal waiter printed the notice"
  settle
  release
  wait
  all_answered h w1 w2
  eq "C8: the holder (wrong passphrase) was refused, not unlocked" "$(mcp_ok h)" false
  note "C8: the holder got $(mcp_type h): $(mcp_msg h)"
  # the two waiters: exactly one asked (2nd dialog), both end unlocked
  eq "C8: the waiter agent ok" "$(mcp_ok w1)" true
  eq "C8: the waiter terminal exit code" "$(term_rc w2)" 0
  dlg_check C8 2
  guard_backend
  timeout 30 qbit-vault list >"$R/after.out" 2>"$R/after.err" </dev/null
  eq "C8: afterwards the vault is unlocked (list rc)" "$?" 0
  eq "C8: ... without a new dialog" "$(dlg_opens)" 2
  audit_eq refusal 1
  audit_le unlock 1
  end_case 90 "holder:$(mcp_short h) agent:$(mcp_short w1) terminal:$(term_short w2)"
}

case_c9() {
  begin_case C9 "a leftover <home>/run/<id>.unlocking (junk, 0644) never blocks; becomes 0600"
  local lk=$RUN/$VAULT_ID.unlocking
  printf junk >"$lk"
  chmod 644 "$lk"
  eq "C9: the leftover is 0644 before" "$(stat -c %a "$lk")" 644
  fz_queue "wait=$R/rel,do=answer"
  burst 2
  wait_for 20 dlg_open_n 1 || fail "C9: a dialog opened (the leftover did not block)"
  settle
  release
  wait
  all_answered m1 m2
  expect_mcp_ok m1 m2
  dlg_check C9 1
  after_release m1 m2
  audit_eq unlock 1
  audit_eq refusal 0
  eq "C9: the leftover is 0600 after" "$(stat -c %a "$lk")" 600
  note "C9: the leftover keeps its junk content ($(stat -c %s "$lk") bytes): the product never writes to the lock file"
  eq "C9: the lock file holds no passphrase" "$(grep -c "$PASSPHRASE" "$lk")" 0
  # test cleanup: the junk was the test's, not the product's
  : >"$lk"
  end_case 90 "$(mcp_short m1) $(mcp_short m2)"
}

# hygiene: after everything, what the cases left behind
case_c10() {
  begin_case C10 "hygiene: lock file empty and 0600, outcome stamp only a time, no passphrase anywhere, audit entries, no process left"
  local lk=$RUN/$VAULT_ID.unlocking f out
  eq "C10: the run dir is 0700" "$(stat -c %a "$RUN")" 700
  eq "C10: the lock file is 0600" "$(stat -c %a "$lk")" 600
  eq "C10: the lock file is empty" "$(stat -c %s "$lk")" 0
  eq "C10: the lock file is still there (never removed)" "$([[ -e $lk ]] && echo yes)" yes
  for f in "$RUN"/*; do
    eq "C10: $(basename "$f" | sed "s/$VAULT_ID/<id>/") is 0600" "$(stat -c %a "$f")" 600
  done
  # a cancelled terminal dialog leaves the outcome stamp; make one now
  fz_queue 'do=cancel'
  timeout 60 qbit-vault unlock >"$R/c.out" 2>"$R/c.err" </dev/null
  eq "C10: a cancelled unlock exits 1" "$?" 1
  out=$RUN/$VAULT_ID.unlock-outcome
  eq "C10: the outcome stamp exists, 0600" "$(stat -c %a "$out" 2>/dev/null)" 600
  grep -Eq '^[0-9]+$' "$out" && pass "C10: the outcome stamp holds only a time ($(wc -c <"$out") bytes of digits)" || fail "C10: the outcome stamp holds only a time" "$(head -c 60 "$out" | tr '\n' ' ')"
  eq "C10: the lock file is still empty after a cancel" "$(stat -c %s "$lk")" 0
  # the cooldown marker (an agent cancel) holds only a time
  fz_queue 'do=cancel'
  mcp_start m1
  wait_for 20 ready m1
  go
  wait
  local mk
  mk=$(find "$RUN" -name '*.cancelled' -type f | head -n 1)
  [[ -n $mk ]] && pass "C10: an agent cancel wrote the cooldown marker" || fail "C10: an agent cancel wrote the cooldown marker"
  eq "C10: the cooldown marker holds one key, a time" "$(jq -c 'keys' "$mk" 2>/dev/null)" '["cancelled_at"]'
  # the unlock that ends it
  fz_queue 'do=answer'
  timeout 60 qbit-vault unlock >"$R/u.out" 2>"$R/u.err" </dev/null
  eq "C10: unlock exits 0" "$?" 0
  eq "C10: a successful unlock removed the outcome stamp" "$([[ -e $out ]] && echo yes || echo no)" no
  eq "C10: ... and the cooldown marker" "$(find "$RUN" -name '*.cancelled' -type f | wc -l)" 0

  step "C10: the passphrase and the secret value are in no file and no transcript"
  local pb64 pb64u hits
  pb64=$(printf '%s' "$PASSPHRASE" | base64 -w0)
  # self-check: a planted passphrase is found
  printf 'x %s y' "$PASSPHRASE" >"$WORK/planted.txt"
  grep -rlF "$PASSPHRASE" "$WORK" >/dev/null 2>&1 && pass "C10: the scan finds a planted passphrase (self-check)" || fail "C10: the scan finds a planted passphrase (self-check)"
  : >"$WORK/planted.txt"
  local what needle
  for what in "the passphrase" "the passphrase in base64" "the wrong passphrase" "the secret value"; do
    case $what in
    "the passphrase") needle=$PASSPHRASE ;;
    "the passphrase in base64") needle=$pb64 ;;
    "the wrong passphrase") needle=$WRONG ;;
    *) needle=$VALUE ;;
    esac
    hits=$(grep -rlaF -- "$needle" "$HOME" "$XDG_RUNTIME_DIR" "$WORK" "$F/log" "$F/queue" 2>/dev/null | head -n 3 | tr '\n' ' ')
    eq "C10: no file under HOME, the runtime dir, the transcripts or the dialog log holds $what" "$hits" ""
  done
  eq "C10: the dialog log never holds the passphrase" "$(grep -cF "$PASSPHRASE" "$F/log")" 0
  eq "C10: nothing under the vault home or run dir is group/world readable" "$(find "$HOME_V" "$XDG_RUNTIME_DIR" -type f -perm /077 | wc -l)" 0

  step "C10: the audit log"
  qbit-vault audit --verify >"$R/v.out" 2>"$R/v.err" </dev/null
  eq "C10: audit --verify passes (rc)" "$?" 0
  qbit-vault audit --tail 5000 >"$R/audit.out" 2>"$R/audit.err" </dev/null
  eq "C10: audit prints (rc)" "$?" 0
  AUDIT=$R/audit.out
  printf '      audit events (%s lines): %s\n' "$(wc -l <"$AUDIT")" "$(awk '{print $2}' "$AUDIT" | sort | uniq -c | tr '\n' ' ')"
  grep -qE ' init ' "$AUDIT" && pass "C10: audit has the init" || fail "C10: audit has the init"
  grep -qE ' capture .*'"$NAME" "$AUDIT" && pass "C10: audit has the capture of $NAME" || fail "C10: audit has the capture"
  grep -q ' unlock ' "$AUDIT" && pass "C10: audit records unlocks by agents" || note "C10: audit has no unlock event"
  eq "C10: no passphrase in the audit output" "$(grep -c "$PASSPHRASE" "$AUDIT")" 0
  eq "C10: refusals audited for the agent waiters that were declined" "$(grep -c 'refusal=vault_locked' "$AUDIT" | awk '{print ($1>0)?"some":"none"}')" some
  wait_for 10 no_stragglers && pass "C10: no process left behind" || fail "C10: no process left behind"
  DLGS=-
  end_case 120 "hygiene"
}

# C11: the C1 burst on a release that has no unlock gate: four dialogs are the user's report.
case_c11() {
  begin_case C11 "the C1 burst on $RELEASE: its dialog count is reported (old releases open one dialog per process)"
  fz_queue "wait=$R/rel,do=answer" "wait=$R/rel,do=answer" "wait=$R/rel,do=answer" "wait=$R/rel,do=answer" "wait=$R/rel,do=answer" "wait=$R/rel,do=answer"
  burst 4
  wait_for 20 dlg_open_n 4 || note "C11: fewer than 4 dialogs opened within 20 s"
  settle
  local open
  open=$(dlg_opens)
  release
  wait
  all_answered m1 m2 m3 m4
  local o="" t n
  for t in m1 m2 m3 m4; do o+="$(mcp_short $t) "; done
  n=$(dlg_opens)
  DLGS=$n
  printf 'REPORT  %s opened %s unlock dialog(s) for 4 concurrent MCP servers (%s open at the same time, %s overlapping opens); outcomes: %s\n' "$RELEASE" "$n" "$open" "$(dlg_overlaps)" "$o"
  if [[ $n -eq 4 ]]; then pass "C11: $RELEASE opened 4 dialogs for 4 processes (the reported behavior)"; else note "C11: $RELEASE opened $n dialogs, not 4"; fi
  pass "C11: the old release's count was observed and reported ($n)"
  end_case 120 "$o max-open=$open"
}

setup
case $MODE in
full)
  case_c1
  case_c2 mcp
  case_c2 list
  case_c2 unlock
  case_c3
  case_c4
  case_c5
  case_c6
  case_c7
  case_c8
  case_c9
  case_c10
  ;;
c11) case_c11 ;;
*) abort "unknown mode $MODE" ;;
esac

printf '\n'
cat "$WORK/table"
rm -rf "$WORK"
printf '\n%d passed, %d failed\n' "$PASSES" "$FAILS"
[[ $FAILS -eq 0 ]]
