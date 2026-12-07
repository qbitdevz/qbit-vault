package keychain

import (
	"runtime"
	"strconv"
	"strings"

	"github.com/zalando/go-keyring"
)

// entryLabel is the name the OS keychain shows for the master key of vaultID,
// so a person looking in KWallet, Seahorse or Keychain Access can find it.
func entryLabel(vaultID string) string { return "qbit-vault master key (vault " + vaultID + ")" }

// setEntry writes the keychain entry {service, user} = pass. go-keyring names
// a Secret Service item "Password for '<user>' on '<service>'" and offers no
// way to change it, so on Linux os_linux.go replaces this with a writer that
// uses label; elsewhere the platform names the entry after service and user.
var setEntry = func(service, user, pass, _ string) error { return keyring.Set(service, user, pass) }

// locateEntry says where the entry {service, user} lives, on one line, for
// `doctor`. It reads no value and never asks to unlock anything.
var locateEntry = func(service, user string) string { return staticLocation(runtime.GOOS, service, user) }

// MockInit is for tests: go-keyring's in-memory keychain, and the Secret
// Service writer and locator replaced so that no test reaches D-Bus or the
// user's real keychain. It never runs in a release path.
func MockInit() {
	keyring.MockInit()
	setEntry = func(service, user, pass, _ string) error { return keyring.Set(service, user, pass) }
	locateEntry = func(service, user string) string {
		return "test keychain: service " + strconv.Quote(service) + ", account " + strconv.Quote(user)
	}
}

// Locate is the `keychain` line of doctor: where the master key of vaultID
// is kept in mode. It names a file, a keychain program, a collection and an
// entry, never a value.
func Locate(home, vaultID string, mode Mode) string {
	if mode == ModePassphrase {
		return string(ModePassphrase) + ": " + keyFilePath(home)
	}
	return locateEntry(service, account(vaultID))
}

// staticLocation is where go-keyring keeps {service, user} on goos, when that
// needs no question to the system: the macOS login keychain names a generic
// password after its service; the Windows Credential Manager names it
// "<service>:<user>".
func staticLocation(goos, service, user string) string {
	switch goos {
	case "darwin":
		return "macOS login keychain: item " + strconv.Quote(service) + ", account " + strconv.Quote(user) + " (Keychain Access)"
	case "windows":
		return "Windows Credential Manager: generic credential " + strconv.Quote(service+":"+user)
	default:
		return string(ModeSecretSvc) + ": service " + strconv.Quote(service) + ", account " + strconv.Quote(user)
	}
}

// providerName names the program that owns the Secret Service bus name, from
// its process name (/proc/<pid>/comm, at most 15 bytes).
func providerName(comm string) string {
	switch {
	case comm == "":
		return "an unknown program"
	case strings.HasPrefix(comm, "kwalletd"), comm == "ksecretd":
		return "KWallet (" + comm + ")"
	case strings.HasPrefix(comm, "gnome-keyring"):
		return "GNOME Keyring (" + comm + ")"
	case strings.HasPrefix(comm, "keepassxc"):
		return "KeePassXC (" + comm + ")"
	default:
		return comm
	}
}

// describeSecretService is the Secret Service line of doctor. collection and
// item are labels; an empty item means no entry matched {service, user}, and
// searchFailed that the provider did not answer the search, so nothing is
// known about the entry.
func describeSecretService(comm, collection, item, service, user string, searchFailed bool) string {
	s := string(ModeSecretSvc) + ": " + providerName(comm)
	if searchFailed {
		return s + ", could not search it for service " + strconv.Quote(service) + ", account " + strconv.Quote(user) + " (no answer)"
	}
	if collection != "" {
		s += ", collection " + strconv.Quote(collection)
	}
	if item == "" {
		return s + ", no entry found for service " + strconv.Quote(service) + ", account " + strconv.Quote(user)
	}
	return s + ", item " + strconv.Quote(item)
}
