package doctor

import "testing"

func TestIdentifiersCheckIsInformational(t *testing.T) {
	const detail = "secrets that look like identifiers (1): SSH_USER (global); if one is not secret, run 'qbit-vault edit NAME --kind text'"
	r := unusedReport(t, func() (Opened, error) { return Opened{Keychain: "os", IdentifiersDetail: detail}, nil })
	c, ok := find(r, "identifiers")
	if !ok || c.Status != OK || c.Detail != detail || !r.OK {
		t.Fatalf("check = %+v ok=%v report ok=%v", c, ok, r.OK)
	}
}

func TestIdentifiersCheckIsAbsentWhenLockedOrNothingToSay(t *testing.T) {
	r := unusedReport(t, func() (Opened, error) { return Opened{}, ErrLocked })
	if _, ok := find(r, "identifiers"); ok {
		t.Fatal("a locked vault reports identifiers")
	}
	r = unusedReport(t, func() (Opened, error) { return Opened{Keychain: "os"}, nil })
	if _, ok := find(r, "identifiers"); ok {
		t.Fatal("an empty detail adds a check")
	}
}
