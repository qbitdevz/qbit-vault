#!/usr/bin/env bash
# Runs inside the demo container (see ../make.sh). Drives the real qbit-vault in a
# real desktop session, end to end, while ffmpeg records the X display.
#   scenario.sh LANG FMT      LANG en|es   FMT 916|169
# Writes $OUT/desktop.mkv (the recording) and $OUT/marks.txt (seconds since the
# first frame of each moment the video is cut on) and, with DEBUG=1, PNGs.
# Any miss (a dialog that does not show or does not close, a button that is not found, a
# command that exits with an error, an agent that prints nothing, a recorder that dies)
# makes it exit non-zero, with the reason in $OUT/failures.txt; $OUT/status.txt says "ok"
# only when the whole run was clean. make.sh requires it.
set -u
LANGC=${1:?en|es}; FMT=${2:?916|169}
source /promo/desktop/lib.sh
source /promo/desktop/geometry-$FMT.sh
export QBIT_VAULT_LOCALE=$LANGC
export QV_AGENT_LOCALE=$([ "$LANGC" = es ] && echo es-ES || echo en-US)
# What the run below does, to be checked at the end (finish): dialogs answered (init 2,
# unlock 1, set 1, allow 1, ssh-import 1, grant 1, agent's request 1, export 3) and
# commands typed (init, unlock, set, agent eval, ssh-import, ssh-list, grant, exec,
# agent request-key, ssh-export, the TUI).
EXPECT_DIALOGS=11 EXPECT_COMMANDS=11
PASS=demo-passphrase-not-a-secret     # fake, to open the demo vault
EXPORT_PASS=demo-export-pass          # fake, to protect the exported key
snap() { [ -z "${DEBUG:-}" ] || import -window root "$OUT/dbg-$1.png"; }
passphrase() { dlg_wait 40; snap "$2"; sleep "${3:-0.5}"; dlg_type "$1"; sleep 0.3; xdotool key Return; dlg_done; }

bash /promo/desktop/prepare.sh
start_desktop "$DESK_W" "$DESK_H"
YOU="you@acme-api"; AGENT="agent - MCP client"
START_DIR=$HOME/acme-api   term "$YOU"   "$TERM_GEOM" "$TERM_FONT"
START_DIR=$HOME/agent-work term "$AGENT" "$TERM_GEOM" "$TERM_FONT"
YOU_ID=$(wait_window "$YOU" 5) || fail "the terminal \"$YOU\" is not there"
YOU_RECT=$(frame_rect "$YOU_ID")
sleep 1
start_recording "$DESK_W" "$DESK_H" "$OUT/desktop.mkv"
sleep 1.5

# ---- set up the vault (real passphrase dialogs) ------------------------------
mark init_start
typeln "$YOU" "qbit-vault init --passphrase --agents claude-code"
passphrase "$PASS" init1 0.8
passphrase "$PASS" init2 0.4
sleep 1.5; mark init_end
clr "$YOU"
typeln "$YOU" "qbit-vault unlock"
passphrase "$PASS" unlock 0.5
sleep 0.6; clr "$YOU"; clr "$AGENT"; sleep 0.8

# ---- S3: a secret, an agent that asks, a redacted command --------------------
mark s3_start
typeln "$YOU" "qbit-vault set OPENAI_API_KEY --global --kind secret"
dlg_wait 40; snap s3-save; sleep 0.9; dlg_type "sk-demo-TESTSECRET-4f7a91"; sleep 0.5; xdotool key Return; dlg_done
sleep 1.0; mark s3_agent
typeln "$AGENT" "agent eval"
dlg_wait 40; snap s3-allow; sleep 1.6; dlg_click_ok; dlg_done
sleep 2.3; mark s3_end

# ---- S4: SSH keys ------------------------------------------------------------
clr "$YOU"
mark s4_start
typeln "$YOU" "qbit-vault ssh-import CI_KEY --file ~/deploy_key --global --comment ci"
dlg_wait 40; snap s4-remove; sleep 0.9; dlg_click_ok; dlg_done
sleep 1.5
clr "$YOU"                                   # clear first, so the zoom change happens on a blank screen
for _ in $(seq "${ZOOM_STEPS:-1}"); do xdotool key ctrl+minus; sleep 0.12; done   # the ssh-list table is wide
sleep 0.1; place_frame "$YOU_ID" $YOU_RECT; sleep 0.2; clr "$YOU"
mark s4_list
typeln "$YOU" "qbit-vault ssh-list"
sleep 1.7
clr "$YOU"
xdotool key ctrl+0; sleep 0.2; place_frame "$YOU_ID" $YOU_RECT; sleep 0.2; clr "$YOU"
mark s4_grant
typeln "$YOU" "qbit-vault grant CI_KEY --scope project"
dlg_wait 40; snap s4-grant; sleep 0.9; dlg_click_ok; dlg_done
sleep 0.4; clr "$YOU"; mark s4_exec
typeln "$YOU" "qbit-vault exec --ssh-agent CI_KEY -- ssh-add -l"
sleep 2.0; mark s4_end

# ---- S5: the agent asks for a key; encrypted export --------------------------
clr "$AGENT"; sleep 0.2
mark s5_start
typeln "$AGENT" "agent request-key"
dlg_wait 40; snap s5-ask; sleep 1.3; dlg_click_ok; dlg_done
sleep 1.3; mark s5_result; sleep 0.4
clr "$YOU"; sleep 0.2; mark s5_export
typeln "$YOU" "qbit-vault ssh-export SSH_HOST_KEY --private --out ~/deploy.enc"
passphrase "$EXPORT_PASS" s5-pass1 0.3
passphrase "$EXPORT_PASS" s5-pass2 0.2
dlg_wait 40; snap s5-confirm; sleep 0.8; dlg_click_ok; dlg_done
sleep 1.5; mark s5_end

# ---- TUI tour ----------------------------------------------------------------
xdotool mousemove "$DESK_W" "$DESK_H"
START_DIR=$HOME/acme-api term "qbit-vault TUI" "100x24+10+10" "$TUI_FONT"
TUI=$(wait_window "qbit-vault TUI" 10) || fail "the TUI terminal is not there"
set -- $TUI_RECT; place_frame "$TUI" "$1" "$2" "$3" "$4"
sleep 0.4; focus "qbit-vault TUI"
typeln "qbit-vault TUI" "qbit-vault"
sleep 1.6; mark tui_start
snap tui1
send "qbit-vault TUI" 2; sleep 1.2
send "qbit-vault TUI" 4; sleep 1.2
send "qbit-vault TUI" 1; sleep 1.2
mark tui_end
send "qbit-vault TUI" q; sleep 1

# Every dialog above was answered and closed, every command exited 0, the recorder ended
# cleanly: only then is the recording "ok" (status.txt, which make.sh requires).
finish "$EXPECT_DIALOGS" "$EXPECT_COMMANDS"
