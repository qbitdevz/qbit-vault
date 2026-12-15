# Desktop of the 9:16 recording. It is recorded at 1140x1100 (as wide as the widest
# dialog, the zenity question, needs) and scaled by 0.947 into the 1080x1042 desk of
# the vertical frame (motion/layout.json).
DESK_W=1140 DESK_H=1100
TERM_GEOM=64x25+8+8        # colsxrows+x+y of the terminals (they share the spot)
TERM_FONT="JetBrains Mono 11.4"   # big text: 64 columns; one ctrl+minus step gives 77, where ssh-list wraps cleanly
ZOOM_STEPS=1
DLG_FULL_WIDTH=1           # dialogs use the full width of the frame
TUI_FONT="JetBrains Mono 7.5"
TUI_RECT="10 10 1056 739"  # x y w h of the TUI window frame (scales to the 1000x700 panel)
