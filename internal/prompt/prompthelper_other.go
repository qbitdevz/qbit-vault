//go:build !linux && !darwin

package prompt

import "errors"

// The prompt helper exists on Linux and macOS only (helperSupported); here
// nothing is ever inspected.

func resolveFile(string) (string, error) { return "", errors.New("not supported on this system") }

func statFacts(string) (fileFacts, error) {
	return fileFacts{}, errors.New("not supported on this system")
}

func readLinkFile(string) (string, error) { return "", errors.New("not supported on this system") }
