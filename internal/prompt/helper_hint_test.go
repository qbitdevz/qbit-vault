package prompt

import (
	"os"
	"strings"
	"testing"
)

// scripts/install.sh prints the same hint, in shell, and its test expects
// that same text.
func TestInstallerPrintsTheSameHelperHint(t *testing.T) {
	for file, want := range map[string]string{
		"../../scripts/install.sh":      `say "hint: ` + HelperHint + `"`,
		"../../scripts/install_test.sh": `hint="hint: ` + HelperHint + `"`,
	} {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(raw), want) {
			t.Fatalf("%s does not hold prompt.HelperHint word for word", file)
		}
	}
}

// A Linux desktop with neither zenity nor kdialog asks in the terminal, so an
// agent's question has no window: MissingHelper is what lets doctor, init
// and the installer say so.
func TestMissingHelperOnALinuxDesktopWithoutDialogs(t *testing.T) {
	for _, tt := range []struct {
		name    string
		goos    string
		vars    map[string]string
		helpers []string
		interop bool
		want    bool
	}{
		{"x11 desktop, no helper", "linux", map[string]string{"DISPLAY": ":0"}, nil, false, true},
		{"wayland desktop (Hyprland), no helper", "linux", map[string]string{"WAYLAND_DISPLAY": "wayland-1"}, nil, false, true},
		{"zenity installed", "linux", map[string]string{"WAYLAND_DISPLAY": "wayland-1"}, []string{"zenity"}, false, false},
		{"kdialog installed", "linux", map[string]string{"DISPLAY": ":0"}, []string{"kdialog"}, false, false},
		{"no display (ssh, server)", "linux", nil, nil, false, false},
		{"QBIT_VAULT_PROMPT chosen", "linux", map[string]string{"DISPLAY": ":0", EnvBackend: "tty"}, nil, false, false},
		{"WSL uses the Windows dialog", "linux", map[string]string{"DISPLAY": ":0", "WSL_DISTRO_NAME": "Ubuntu"}, []string{"powershell.exe"}, true, false},
		{"macOS", "darwin", map[string]string{"DISPLAY": ":0"}, nil, false, false},
		{"Windows", "windows", map[string]string{"DISPLAY": ":0"}, nil, false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			e := envOf(tt.goos, tt.vars, tt.helpers...)
			if tt.interop {
				e = wslEnv(tt.vars, true, tt.helpers...)
			}
			if got := missingHelperWith(e); got != tt.want {
				t.Fatalf("missingHelperWith = %v, want %v", got, tt.want)
			}
		})
	}
}
