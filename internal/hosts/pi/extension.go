package pi

import "regexp"

// extensionVersionRE is a semantic version without a leading "v": what
// package.json holds and what follows "pi-v" in the tag.
var extensionVersionRE = regexp.MustCompile(`^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(-[0-9A-Za-z]+(\.[0-9A-Za-z]+)*)?$`)

// ExtensionInstall is the command that installs the extension at version, the
// way ExtensionInstallCommand and ExtensionInstallCommandPi spell it: through
// Gentle Shell (`gentle-shell -- install <source>`) or plain Pi (`pi install
// <source>`). It runs only after the user confirmed `qbit-vault update`
// (odd/tasks/update-notice.md S5). version is read from another binary, so
// anything that is not a plain semantic version is refused (ok false): it never
// reaches an argument.
func ExtensionInstall(version string, gentleShell bool) (program string, args []string, ok bool) {
	if !extensionVersionRE.MatchString(version) {
		return "", nil, false
	}
	source := "git:github.com/qbitdevz/qbit-vault@pi-v" + version
	if gentleShell {
		return "gentle-shell", []string{"--", "install", source}, true
	}
	return "pi", []string{"install", source}, true
}
