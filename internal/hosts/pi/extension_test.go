package pi

import (
	"strings"
	"testing"
)

func TestExtensionInstallBuildsTheCommandsOfTheSuggestion(t *testing.T) {
	prog, args, ok := ExtensionInstall(ExtensionVersion, true)
	if !ok || prog+" "+strings.Join(args, " ") != ExtensionInstallCommand {
		t.Fatalf("gentle-shell: %q %q %v, want %q", prog, args, ok, ExtensionInstallCommand)
	}
	prog, args, ok = ExtensionInstall(ExtensionVersion, false)
	if !ok || prog+" "+strings.Join(args, " ") != ExtensionInstallCommandPi {
		t.Fatalf("pi: %q %q %v, want %q", prog, args, ok, ExtensionInstallCommandPi)
	}
}

func TestExtensionInstallNamesTheGivenVersion(t *testing.T) {
	_, args, ok := ExtensionInstall("0.2.8", true)
	if !ok || len(args) != 3 || args[0] != "--" || args[1] != "install" || args[2] != "git:github.com/qbitdevz/qbit-vault@pi-v0.2.8" {
		t.Fatalf("args = %q ok=%v", args, ok)
	}
}

func TestExtensionInstallRefusesAnythingButAVersion(t *testing.T) {
	for _, v := range []string{"", "0.2", "v0.2.8", "0.2.8; rm -rf /", "--force", "../0.2.8", "0.2.8 x", "0.2.8\n", "01.2.3", "1.2.3-", "1.2.3-a b"} {
		if _, _, ok := ExtensionInstall(v, true); ok {
			t.Errorf("accepted %q", v)
		}
	}
	for _, v := range []string{"0.2.8", "10.20.30", "1.0.0-beta.1"} {
		if _, _, ok := ExtensionInstall(v, false); !ok {
			t.Errorf("refused %q", v)
		}
	}
}
