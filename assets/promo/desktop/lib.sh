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

OUT=${OUT:-/out}
T0=
MARKS=$OUT/marks.txt

now() { date +%s.%N; }
# mark NAME: logs the seconds since the first recorded frame.
mark() { awk -v a="$(now)" -v b="$T0" -v n="$1" 'BEGIN{printf "%.3f %s\n", a-b, n}' >>"$MARKS"; }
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
  wait_window "$title" 15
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

focus() { local id; id=$(wait_window "$1" 5) && { xdotool windowactivate --sync "$id" 2>/dev/null; xdotool windowfocus "$id" 2>/dev/null; sleep 0.15; }; }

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
  # A dialog that never appears ends the recording: typing and clicking at
  # fixed places with no dialog would record a broken scene.
  DLG=$(wait_window "QBit Vault" "${1:-30}") || { echo "error: no QBit Vault dialog within ${1:-30}s (step: ${STEP:-?})" >&2; exit 3; }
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
  DLG_T_OPEN=$(awk -v a="$(now)" -v b="$T0" 'BEGIN{printf "%.3f", a-b}'); DLG_BOX="$x $y $fw $fh"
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
# dlg_click_ok / dlg_click_cancel: the two buttons at the bottom right of every dialog
# (Cancel left of OK; the OK button is the right-most one).
dlg_click_ok()     { dlg_geom; mouse_to $((GX + GW - 122)) $((GY + GH - 48)); sleep 0.35; xdotool click 1 >/dev/null 2>&1; }
dlg_click_cancel() { dlg_geom; mouse_to $((GX + GW - 341)) $((GY + GH - 48)); sleep 0.35; xdotool click 1 >/dev/null 2>&1; }
# dlg_row N: clicks the Nth row (1-based) of a list dialog.
dlg_row() { dlg_geom; mouse_to $((GX + GW / 2)) $((GY + ${LIST_TOP:-190} + ($1 - 1) * ${ROW_H:-68})); sleep 0.3; xdotool click 1; }
# dlg_type TEXT: types in the dialog's entry.
dlg_type() { xdotool type --delay "${TYPE_DELAY_DLG:-38}" --clearmodifiers -- "$1" >/dev/null 2>&1; }
# dlg_done: waits until the dialog is gone and logs "open close x y w h" to dialogs.txt
# (seconds since the first frame, and the dialog frame in desktop pixels): the video
# zooms in on it.
dlg_done() {
  for _ in $(seq 300); do xdotool search --onlyvisible --name "QBit Vault" >/dev/null 2>&1 && { sleep 0.1; continue; }; break; done
  echo "${DLG_T_OPEN:-0} $(awk -v a="$(now)" -v b="$T0" 'BEGIN{printf "%.3f", a-b}') ${DLG_BOX:-0 0 0 0}" >>"$OUT/dialogs.txt"
}

start_recording() { # WIDTH HEIGHT FILE
  rm -f "$OUT/progress.txt"
  ffmpeg -nostdin -y -loglevel error -progress "$OUT/progress.txt" -f x11grab -framerate 30 -video_size "$1x$2" -draw_mouse 1 -i :99 \
    -c:v libx264 -preset ultrafast -crf 10 -pix_fmt yuv444p "$3" &
  FFPID=$!
  for _ in $(seq 100); do grep -q '^frame=[1-9]' "$OUT/progress.txt" 2>/dev/null && break; sleep 0.1; done
  T0=$(now)
  : >"$MARKS"; : >"$OUT/dialogs.txt"
}
stop_recording() { kill -INT "$FFPID" 2>/dev/null; wait "$FFPID" 2>/dev/null || true; }
