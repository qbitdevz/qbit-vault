#!/usr/bin/env bash
# Self-test of the failure paths of the recording helpers (lib.sh) and of the stand-in
# agent: a missed dialog, a click that finds no button, a dialog that stays open, a command
# that exited with an error, a recorder that died, an agent that prints nothing must each
# FAIL (exit 3 / 1 with the reason in failures.txt), and the good paths must pass. Runs in
# the demo image on its own Xvfb; started by ../selftest.sh. No qbit-vault involved: the
# dialogs are plain zenity windows named like the real ones.
set -u
source /promo/desktop/lib.sh
source /promo/desktop/geometry-916.sh
start_desktop "$DESK_W" "$DESK_H"
fails=0
# A case runs in a subshell with a directory of its own (OUT), made and removed here in the
# parent: the parent reads that case's failures.txt afterwards, and no temp dir is left.
newcase() { OUT=$1; export OUT; MARKS=$OUT/marks.txt; T0=$(now); DLG_OPENED=0 DLG_CLOSED=0 FFPID=; STEP=selftest; }
# expect NAME STATUS TEXT FUNCTION: runs FUNCTION in a subshell; it must end with STATUS and
#   - STATUS 0: leave no failures.txt (a case that passes recorded no failure);
#   - STATUS 3 (a failure through fail()): write TEXT in the failures.txt of THAT case.
expect() {
  local name=$1 want=$2 text=$3 fn=$4 rc dir why=
  pkill -f 'zenity.real|display -geometry' 2>/dev/null; sleep 0.3   # no window of a previous case may be left over
  dir=$(mktemp -d)
  ( newcase "$dir"; "$fn" ) >"$dir.log" 2>&1; rc=$?
  [ "$rc" -eq "$want" ] || why="exit $rc (want $want)"
  if [ -z "$why" ] && [ "$want" -eq 0 ] && [ -e "$dir/failures.txt" ]; then why="passed but wrote failures.txt: $(head -c 200 "$dir/failures.txt")"; fi
  if [ -z "$why" ] && [ "$want" -ne 0 ]; then
    [ -s "$dir/failures.txt" ] || why="no failures.txt written by the case"
    if [ -z "$why" ] && [ -n "$text" ] && ! grep -q -- "$text" "$dir/failures.txt"; then
      why="failures.txt of the case lacks '$text': $(head -c 300 "$dir/failures.txt")"
    fi
  fi
  if [ -z "$why" ]; then echo "ok   $name"
  else echo "FAIL $name: $why"; sed 's/^/     | /' "$dir.log"; fails=$((fails + 1)); fi
  rm -rf "$dir" "$dir.log"
}
question() { ( zenity --question --title="QBit Vault" --text="$1" --ok-label="${2:-OK}" --cancel-label="${3:-Cancel}"; echo $? >"$OUT/zenity.rc" ) >/dev/null 2>&1 & }
check_rc() { sleep 0.5; [ "$(cat "$OUT/zenity.rc")" = "$1" ] || { echo "zenity ended with $(cat "$OUT/zenity.rc" 2>/dev/null), wanted $1"; return 1; }; }

t_no_dialog()     { dlg_wait 2; }
t_never_closes()  { question "stays open"; dlg_wait 5; dlg_done 2; }
t_no_buttons()    { ( display -geometry 400x200+100+100 -title "QBit Vault" xc:"#0B121B" >/dev/null 2>&1 & ); dlg_wait 5; dlg_click_ok; }
t_ok()            { question "Allow it?  And a second line that is quite a bit longer than the first one"; dlg_wait 5; dlg_click_ok; dlg_done; check_rc 0; }
t_cancel()        { question "Allow it?"; dlg_wait 5; dlg_click_cancel; dlg_done; check_rc 1; }
t_ok_es()         { question "¿Permitir?" Aceptar Cancelar; dlg_wait 5; dlg_click_ok; dlg_done; check_rc 0; }
t_entry()         { ( zenity --entry --title="QBit Vault" --text="Value:" --ok-label=Save --cancel-label=Cancel >"$OUT/entry.out" 2>/dev/null; echo $? >"$OUT/zenity.rc" ) & dlg_wait 5; dlg_click_ok; dlg_done; check_rc 0; }
t_list()          { ( zenity --list --radiolist --title="QBit Vault" --text="How long?" --column=" " --column="Choice" TRUE Once FALSE Session FALSE No --ok-label=Continue --cancel-label=Cancel >"$OUT/list.out" 2>/dev/null; echo $? >"$OUT/zenity.rc" ) & dlg_wait 5; dlg_click_ok; dlg_done; check_rc 0; }
t_one_button()    { question "Two buttons"; dlg_wait 5; dlg_click 3; }
t_extra_dialog()  { question "one"; dlg_wait 5; dlg_click_ok; dlg_done; start_recording "$DESK_W" "$DESK_H" "$OUT/r.mkv"; sleep 1; echo "0 cmd" >>"$OUT/cmds.log"; finish 2 1; }
t_cmd_failed()    { start_recording "$DESK_W" "$DESK_H" "$OUT/r.mkv"; sleep 1; echo "0 good" >>"$OUT/cmds.log"; echo "1 qbit-vault broke" >>"$OUT/cmds.log"; finish 0 2; }
t_missing_cmd()   { start_recording "$DESK_W" "$DESK_H" "$OUT/r.mkv"; sleep 1; echo "0 good" >>"$OUT/cmds.log"; finish 0 2; }
t_recorder_died() { start_recording "$DESK_W" "$DESK_H" "$OUT/r.mkv"; sleep 1; kill -KILL "$FFPID"; sleep 0.5; finish 0 0; }
t_finish_ok()     { question "ok"; dlg_wait 5; dlg_click_ok; dlg_done; start_recording "$DESK_W" "$DESK_H" "$OUT/r.mkv"; sleep 1; echo "0 cmd" >>"$OUT/cmds.log"; finish 1 1; [ "$(cat "$OUT/status.txt")" = ok ]; }

expect "dlg_wait: no dialog is a failure"            3 "no QBit Vault dialog" t_no_dialog
expect "dlg_done: a dialog that stays open fails"    3 "still open"           t_never_closes
expect "dlg_click: no buttons is a failure"          3 "no buttons found\|not a button" t_no_buttons
expect "dlg_click: more buttons than there are"      3 "wanted number 3"      t_one_button
expect "click OK on a question"                      0 ""                     t_ok
expect "click Cancel on a question"                  0 ""                     t_cancel
expect "click OK, Spanish labels"                    0 ""                     t_ok_es
expect "click OK on an entry dialog"                 0 ""                     t_entry
expect "click OK on a list dialog"                   0 ""                     t_list
expect "finish: wrong dialog count fails"            3 "expected 2 dialogs"   t_extra_dialog
expect "finish: a command with status 1 fails"       3 "a command failed"     t_cmd_failed
expect "finish: a missing command fails"             3 "expected 2 commands"  t_missing_cmd
expect "finish: a dead recorder fails"               3 "recording did not end cleanly" t_recorder_died
expect "finish: a clean run writes status ok"        0 ""                     t_finish_ok

# ---- the stand-in agent, against a stub mcpclient -------------------------------
stub=$(mktemp -d)
mcp() { printf '#!/bin/sh\n%s\n' "$1" >"$stub/mcpclient"; chmod +x "$stub/mcpclient"; }
agent_run() { PATH=$stub:$PATH QV_AGENT_LOCALE=en-US bash /promo/desktop/bin/agent "$1"; }
okjson='{"result":{"content":[{"type":"text","text":"{\"ok\":true,\"grant\":{\"scope\":\"session\"}}"}]}}'
exitjson='{"result":{"content":[{"type":"text","text":"{\"ok\":true,\"exit_code\":0,\"stdout\":\"key [REDACTED:OPENAI_API_KEY]\\n\"}"}]}}'
refjson='{"result":{"content":[{"type":"text","text":"{\"ok\":false,\"refusal\":{\"type\":\"denied\"}}"}]}}'
agent_case() { # NAME WANT_STATUS TEXT STUB
  local name=$1 want=$2 text=$3 body=$4 rc out
  mcp "$body"; out=$(agent_run eval 2>&1); rc=$?
  if [ "$rc" -eq "$want" ] && { [ -z "$text" ] || grep -q "$text" <<<"$out"; }; then echo "ok   $name"
  else echo "FAIL $name: exit $rc (want $want), wanted text '$text'"; sed 's/^/     | /' <<<"$out"; fails=$((fails + 1)); fi
}
agent_case "agent: answers are shown, exit 0"        0 "REDACTED:OPENAI_API_KEY" "case \"\$(cat \"\$1\")\" in *secret_exec*) printf '%s\\n' '$exitjson';; *) printf '%s\\n' '$okjson';; esac"
agent_case "agent: empty output fails"               1 "no output"               "exit 0"
agent_case "agent: mcpclient error fails, stderr kept" 1 "boom"                  "echo boom >&2; exit 4"
agent_case "agent: a refusal fails"                  1 "was refused"             "printf '%s\\n' '$refjson'"
agent_case "agent: garbage fails"                    1 "not what the tool contract" "echo not-json"

rm -rf "$stub"
[ "$fails" -eq 0 ] && echo "selftest: all passed" || { echo "selftest: $fails failed"; exit 1; }
