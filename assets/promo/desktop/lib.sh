# Helpers shared by the recording scripts. Runs inside the container, as the
# user `ubuntu`, on a private Xvfb display. Nothing here reads the host.

export PATH=/promo/desktop/bin:/opt/bin:$PATH
export DISPLAY=:99
export HOME=/home/ubuntu
export XDG_RUNTIME_DIR=/dev/shm/xdg-runtime   # tmpfs: lets `unlock` cache the key
export QBIT_VAULT_HOME=$HOME/vault
export QBIT_VAULT_NO_REMOTE=1 QBIT_VAULT_NO_UPDATE_CHECK=1
# Real dialogs: QBIT_VAULT_PROMPT stays unset, so qbit-vault picks zenity
# because DISPLAY is set and zenity is installed.
unset QBIT_VAULT_PROMPT
# Twice the pixels: the dialogs and the terminal are crisp at phone size.
export GDK_SCALE=2
export GTK_THEME=Adwaita:dark
export NO_AT_BRIDGE=1 GTK_A11Y=none XCURSOR_SIZE=64 XCURSOR_THEME=Adwaita
export LANG=C.UTF-8 LC_ALL=C.UTF-8

export OUT=${OUT:-/out}   # exported: the terminals' bashrc logs the exit status of every command here
T0=
MARKS=$OUT/marks.txt
STEP=                    # the last mark() name: says where a failure happened (fail() prints it)
DLG_OPENED=0 DLG_CLOSED=0
FFPID=

now() { date +%s.%N; }
# mark NAME: logs the seconds since the first recorded frame. It also sets STEP (the
# global above) to NAME, so a later fail() says after which mark it happened.
mark() { STEP=$1; awk -v a="$(now)" -v b="$T0" -v n="$1" 'BEGIN{printf "%.3f %s\n", a-b, n}' >>"$MARKS"; }

# ---- failures ----------------------------------------------------------------
# Nothing that goes wrong is allowed to pass quietly: a dialog that never came, a button
# that was not found, a command that exited with an error, a recorder that died. Every
# miss goes through fail(), which says what and where (failures.txt, for make.sh, and the
# log), stops the recording and ends the container with a non-zero status. The scenario
# ends with finish(), which only writes status.txt = "ok" when every check passed;
# make.sh does not accept a recording without it.
fail() { # MESSAGE
  echo "FAIL: $1 (step: ${STEP:-start})" | tee -a "$OUT/failures.txt" >&2
  [ -z "$FFPID" ] || stop_recording >/dev/null 2>&1 || true
  exit 3
}
sleepf() { sleep "$1"; }

start_desktop() { # WIDTH HEIGHT
  local W=$1 H=$2
  mkdir -p "$XDG_RUNTIME_DIR" "$HOME/.config/openbox" "$HOME/.themes" "$HOME/.config/gtk-4.0" "$HOME/.config/gtk-3.0" "$HOME/.config/xfce4/terminal"
  chmod 700 "$XDG_RUNTIME_DIR"
  cp -r /promo/desktop/openbox/themes/qbit "$HOME/.themes/"
  # Openbox places every zenity window itself, when it opens, so a dialog never shows at
  # the wrong size or place first: full width (DLG_FULL_WIDTH) or its own size, centred.
  local apps
  if [ -n "${DLG_FULL_WIDTH:-}" ]; then
    apps="<application name=\"zenity*\"><position force=\"yes\"><x>4</x><y>center</y></position><size><width>$(( W - 10 ))</width></size></application>"
  else
    apps="<application name=\"zenity*\"><position force=\"yes\"><x>center</x><y>${DLG_Y:-center}</y></position><size><width>${DLG_WIDTH:-1100}</width></size></application>"
  fi
  sed -e "s#@APPS@#$apps#" -e "s#@TITLESIZE@#${TITLESIZE:-24}#g" /promo/desktop/openbox/rc.xml.in >"$HOME/.config/openbox/rc.xml"
  printf '[Settings]\ngtk-application-prefer-dark-theme=1\ngtk-font-name=Inter 12\ngtk-cursor-blink=false\n' | tee "$HOME/.config/gtk-4.0/settings.ini" >"$HOME/.config/gtk-3.0/settings.ini"
  cp /promo/desktop/gtk.css "$HOME/.config/gtk-3.0/gtk.css"
  cp /promo/desktop/terminalrc "$HOME/.config/xfce4/terminal/terminalrc"
  Xvfb :99 -screen 0 ${W}x${H}x24 -nolisten tcp -dpi 96 >/tmp/xvfb.log 2>&1 &
  for _ in $(seq 50); do xdpyinfo >/dev/null 2>&1 && break; sleep 0.1; done
  echo 'Xcursor.size: 48' | xrdb -merge
  xsetroot -solid '#04070D' -cursor_name left_ptr
  openbox --config-file "$HOME/.config/openbox/rc.xml" >/tmp/openbox.log 2>&1 &
  sleep 1
}

# Launches a terminal: term TITLE COLSxROWS+X+Y [font]
term() {
  local title=$1 geom=$2 font=${3:-}
  local args=(--disable-server --hide-menubar --hide-toolbar --hide-scrollbar --title="$title" --geometry="$geom")
  [ -n "$font" ] && args+=(--font="$font")
  START_DIR=${START_DIR:-$HOME/acme-api} dbus-run-session -- xfce4-terminal "${args[@]}" -x bash --rcfile /promo/desktop/bashrc >/tmp/term-"${title// /_}".log 2>&1 &
  wait_window "$title" 15 >/dev/null || fail "the terminal \"$title\" did not open"
}

wait_window() { # NAME-regexp SECONDS -> prints window id
  local name=$1 t=${2:-20} id
  for _ in $(seq $((t * 10))); do
    id=$(xdotool search --onlyvisible --name "$name" 2>/dev/null | head -1)
    [ -n "$id" ] && { echo "$id"; return 0; }
    sleep 0.1
  done
  return 1
}

focus() { # TITLE: gives the named window the keyboard; a window that is not there is a failure
  local id; id=$(wait_window "$1" 5) || fail "window \"$1\" not found"
  xdotool windowactivate --sync "$id" 2>/dev/null; xdotool windowfocus "$id" 2>/dev/null; sleep 0.15
}

# typeln TITLE TEXT: types TEXT in the named terminal, then Enter.
typeln() {
  [ "$(xdotool getwindowfocus getwindowname 2>/dev/null)" = "$1" ] || focus "$1"
  xdotool type --delay "${TYPE_DELAY:-24}" --clearmodifiers -- "$2" >/dev/null 2>&1
  sleep 0.25
  xdotool key Return
}
# clr TITLE: Ctrl+L in the named terminal.
clr() { focus "$1"; xdotool key ctrl+l; sleep 0.25; }
# send TITLE KEY...: key presses in the named window.
send() { local w=$1; shift; focus "$w"; xdotool key --delay 120 "$@"; }

# ---- dialogs (real zenity windows) -----------------------------------------
# dlg_wait: waits for the next qbit-vault dialog, moves it to DLG_X and the
# vertical place DLG_ANCHOR says (top, center, bottom), leaves its id in $DLG.
dlg_wait() { # [SECONDS]
  # A dialog that never appears ends the recording: typing and clicking with no
  # dialog would record a broken scene.
  DLG=$(wait_window "QBit Vault" "${1:-30}") || fail "no QBit Vault dialog within ${1:-30}s"
  DLG_OPENED=$((DLG_OPENED + 1))
  sleep 0.4   # let GTK size the window to its content
  dlg_geom
  local fl fr ft fb
  read -r fl fr ft fb < <(xprop -id "$DLG" _NET_FRAME_EXTENTS | sed 's/.*= //; s/,//g')
  local fw=$(( GW + fl + fr )) fh=$(( GH + ft + fb ))
  local x=$(( GX - fl )) y=$(( GY - ft ))
  # openbox (see start_desktop) already put it in place; only a safety net here
  if [ "$fw" -gt "$DESK_W" ] || [ "$x" -lt 0 ] || [ $(( x + fw )) -gt "$DESK_W" ]; then
    wmctrl -i -r "$DLG" -e "10,$(( 4 + fl )),$(( y + ft )),$(( DESK_W - 8 - fl - fr )),-1"; sleep 0.4
    dlg_geom; echo "warning: dialog $fw wide was moved by hand" >&2
    fw=$(( GW + fl + fr )); x=4
  fi
  [ -n "${DEBUG:-}" ] && echo "dialog ${GW}x${GH} frame ${fw}x${fh} at $x,$y" >>"$OUT/dlg.log"
  xdotool windowfocus "$DLG" 2>/dev/null || true
}
# place_frame ID X Y W H: puts the window FRAME (title bar included) there.
place_frame() {
  local fl fr ft fb
  read -r fl fr ft fb < <(xprop -id "$1" _NET_FRAME_EXTENTS | sed 's/.*= //; s/,//g')
  wmctrl -i -r "$1" -e "10,$(( $2 + fl )),$(( $3 + ft )),$(( $4 - fl - fr )),$(( $5 - ft - fb ))"
}
# frame_rect ID: prints "x y w h" of the window frame (title bar included).
frame_rect() {
  local w gx gy gw gh fl fr ft fb
  w=$(xwininfo -id "$1")
  gx=$(sed -n 's/.*Absolute upper-left X: *//p' <<<"$w"); gy=$(sed -n 's/.*Absolute upper-left Y: *//p' <<<"$w")
  gw=$(sed -n 's/.*Width: *//p' <<<"$w"); gh=$(sed -n 's/.*Height: *//p' <<<"$w")
  read -r fl fr ft fb < <(xprop -id "$1" _NET_FRAME_EXTENTS | sed 's/.*= //; s/,//g')
  echo "$(( gx - fl )) $(( gy - ft )) $(( gw + fl + fr )) $(( gh + ft + fb ))"
}
# mouse_to X Y: glides the pointer there, like a hand would.
mouse_to() {
  local cx cy
  eval "$(xdotool getmouselocation --shell)"; cx=$X; cy=$Y
  local i n=12
  for i in $(seq $n); do
    xdotool mousemove $(( cx + ($1 - cx) * i / n )) $(( cy + ($2 - cy) * i / n ))
    sleep 0.025
  done
}
dlg_geom() { # absolute position and size of the dialog's client area
  local w; w=$(xwininfo -id "$DLG")
  GX=$(sed -n 's/.*Absolute upper-left X: *//p' <<<"$w"); GY=$(sed -n 's/.*Absolute upper-left Y: *//p' <<<"$w")
  GW=$(sed -n 's/.*Width: *//p' <<<"$w"); GH=$(sed -n 's/.*Height: *//p' <<<"$w")
}
# Size of the bottom right corner of the dialog that dlg_buttons grabs (at most; less if the dialog is smaller):
BTN_GRAB_W=640   # the buttons fit in 640 px: two of ~190 px with the margins, even with a long label
BTN_GRAB_H=150   # the button row (68 px at GDK_SCALE=2) and the margin under it fit in 150 px
# dlg_buttons: finds the buttons of the dialog by looking at its pixels, not at fixed
# offsets. A GTK dialog (zenity) puts its buttons in a row at the very bottom, right
# aligned, the OK button last; the label of a button depends on the language (OK /
# Aceptar), so its width does too. Everything above that row is separated from it by the
# empty background of the dialog, so: grab the bottom right (at most BTN_GRAB_W x BTN_GRAB_H px) of the dialog, take the first
# band of rows with any ink above the empty margin at the bottom (the buttons), and in
# the middle row of that band the runs of ink separated by a gap are the buttons.
# Leaves BTN_Y (centre row), BTN_H and BTN_X[] (centre columns, left to right), all in
# screen pixels. (Measured with the theme of this desktop at GDK_SCALE=2, for reference:
# buttons 188x68 px, 16 px between the buttons and from the right and the bottom edges.)
dlg_buttons() {
  dlg_geom
  local h=$BTN_GRAB_H w=$BTN_GRAB_W r
  [ "$h" -le "$GH" ] || h=$GH
  [ "$w" -le "$GW" ] || w=$GW
  local x0=$(( GX + GW - w )) y0=$(( GY + GH - h ))
  r=$(import -window root -crop "${w}x${h}+${x0}+${y0}" -depth 8 txt:- 2>/dev/null | awk -v h="$h" '
    NR == 1 { next }
    { split($1, c, /[,:]/); x = c[1] + 0; y = c[2] + 0; col = substr($3, 1, 7); px[y, x] = col; if (x > maxx) maxx = x }
    function ink(row,   i) { for (i = 0; i <= maxx; i++) if (px[row, i] != bg) return 1; return 0 }
    END {
      # the background is the commonest colour of the bottom 6 rows: the margin under the buttons
      for (y = h - 6; y < h; y++) for (i = 0; i <= maxx; i++) cnt[px[y, i]]++
      best = 0; for (k in cnt) if (cnt[k] > best) { best = cnt[k]; bg = k }
      y = h - 1; while (y >= 0 && !ink(y)) y--
      if (y < 0) exit 1
      yb = y; while (y >= 0 && ink(y)) y--
      yt = y + 1; ym = int((yt + yb) / 2)
      out = yt " " yb; run = 0; gap = 0
      for (i = 0; i <= maxx; i++) {
        if (px[ym, i] != bg) { if (!run) { xs = i; run = 1 } xe = i; gap = 0 }
        else if (run && ++gap > 6) { out = out " " xs " " xe; run = 0 }
      }
      if (run) out = out " " xs " " xe
      print out
    }') || fail "no buttons found at the bottom of the dialog (is it empty?)"
  [ -z "${DEBUG:-}" ] || echo "dialog ${GW}x${GH}: button row scan (band top, band bottom, x runs) in a ${w}x${h} grab: $r" >>"$OUT/dlg.log"
  local -a v; read -ra v <<<"$r"
  [ "${#v[@]}" -ge 4 ] && [ $(( ${#v[@]} % 2 )) -eq 0 ] || fail "unexpected button row in the dialog: '$r'"
  BTN_H=$(( v[1] - v[0] + 1 )); BTN_Y=$(( y0 + (v[0] + v[1]) / 2 )); BTN_X=(); BTN_W=()
  local k
  for (( k = 2; k < ${#v[@]}; k += 2 )); do
    BTN_X+=( $(( x0 + (v[k] + v[k+1]) / 2 )) ); BTN_W+=( $(( v[k+1] - v[k] + 1 )) )
  done
}
# dlg_click N: clicks the Nth button counted from the right (1 = OK, 2 = Cancel).
dlg_click() {
  dlg_buttons
  local n=$1 total=${#BTN_X[@]}
  [ "$n" -le "$total" ] || fail "the dialog has $total button(s), wanted number $n from the right"
  local i=$(( total - n ))
  # a button is at least ~60 px wide and ~40 px tall; anything smaller is not one
  [ "${BTN_W[i]}" -ge 60 ] && [ "$BTN_H" -ge 40 ] || fail "what was found in the button row is not a button (${BTN_W[i]} x ${BTN_H} px)"
  mouse_to "${BTN_X[i]}" "$BTN_Y"; sleep 0.35; xdotool click 1 >/dev/null 2>&1
}
dlg_click_ok()     { dlg_click 1; }
dlg_click_cancel() { dlg_click 2; }
# dlg_row N: clicks the Nth row (1-based) of a list dialog.
dlg_row() { dlg_geom; mouse_to $((GX + GW / 2)) $((GY + ${LIST_TOP:-190} + ($1 - 1) * ${ROW_H:-68})); sleep 0.3; xdotool click 1; }
# dlg_type TEXT: types in the dialog's entry.
dlg_type() { xdotool type --delay "${TYPE_DELAY_DLG:-38}" --clearmodifiers -- "$1" >/dev/null 2>&1; }
# dlg_done [SECONDS]: waits until the dialog is gone. A dialog that is still there after
# its answer (a missed click, a refused entry) is a failure, not something to wait out.
dlg_done() {
  local i
  for (( i = 0; i < ${1:-20} * 10; i++ )); do
    xdotool search --onlyvisible --name "QBit Vault" >/dev/null 2>&1 || break
    sleep 0.1
  done
  ! xdotool search --onlyvisible --name "QBit Vault" >/dev/null 2>&1 || fail "the dialog is still open ${1:-20}s after it was answered"
  DLG_CLOSED=$((DLG_CLOSED + 1))
}

start_recording() { # WIDTH HEIGHT FILE
  REC_FILE=$3
  rm -f "$OUT/progress.txt"
  ffmpeg -nostdin -y -loglevel error -progress "$OUT/progress.txt" -f x11grab -framerate 30 -video_size "$1x$2" -draw_mouse 1 -i :99 \
    -c:v libx264 -preset ultrafast -crf 10 -pix_fmt yuv444p "$3" &
  FFPID=$!
  for _ in $(seq 100); do grep -q '^frame=[1-9]' "$OUT/progress.txt" 2>/dev/null && break; sleep 0.1; done
  grep -q '^frame=[1-9]' "$OUT/progress.txt" 2>/dev/null || fail "the recorder did not start"
  T0=$(now)
  : >"$MARKS"; : >"$OUT/cmds.log"; rm -f "$OUT/failures.txt" "$OUT/status.txt"
}
# stop_recording: ends the recorder and reports how it ended. ffmpeg stopped with SIGINT
# finalises the file and exits with 255 ("Exiting normally, received signal 2"); anything
# else, or an empty file, is a failed recording.
stop_recording() {
  local pid=$FFPID rc=0
  FFPID=
  kill -0 "$pid" 2>/dev/null || { echo "the recorder was not running any more" >&2; return 1; }
  kill -INT "$pid" 2>/dev/null
  wait "$pid" || rc=$?
  case $rc in 0 | 255) ;; *) echo "the recorder exited with status $rc" >&2; return 1 ;; esac
  [ -s "$REC_FILE" ] || { echo "the recording $REC_FILE is empty" >&2; return 1; }
}

# finish EXPECTED_DIALOGS EXPECTED_COMMANDS: the last thing a scenario does. Every dialog it
# opened was answered and closed (and none else is up), every command the terminals ran
# exited 0 (cmds.log is written by desktop/bashrc), the recorder ended cleanly; only then
# does status.txt say "ok".
finish() {
  local want_dlg=$1 want_cmd=$2 n bad
  for _ in $(seq 100); do   # the last prompt may still be printing
    n=$(grep -c . "$OUT/cmds.log" 2>/dev/null || true); [ "${n:-0}" -ge "$want_cmd" ] && break; sleep 0.1
  done
  stop_recording || fail "the recording did not end cleanly"
  [ "$DLG_OPENED" -eq "$want_dlg" ] && [ "$DLG_CLOSED" -eq "$want_dlg" ] || fail "expected $want_dlg dialogs, opened $DLG_OPENED and closed $DLG_CLOSED"
  ! xdotool search --onlyvisible --name "QBit Vault" >/dev/null 2>&1 || fail "a QBit Vault dialog is still open at the end"
  [ "${n:-0}" -eq "$want_cmd" ] || fail "expected $want_cmd commands in the terminals, saw ${n:-0}: $(tr '\n' ';' <"$OUT/cmds.log" 2>/dev/null)"
  bad=$(grep -v '^0 ' "$OUT/cmds.log" || true)
  [ -z "$bad" ] || fail "a command failed (exit status, command): $(tr '\n' ';' <<<"$bad")"
  echo ok >"$OUT/status.txt"
}
