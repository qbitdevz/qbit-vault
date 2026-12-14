package cli

import (
	"testing"

	"github.com/qbitdevz/qbit-vault/internal/grants"
)

// outsideRepository is true only for a directory that is not in a repository:
// not for a repository root (applicable) and not for a paused one.
func TestOutsideRepository(t *testing.T) {
	for _, c := range []struct {
		name string
		cwd  grants.Cwd
		want bool
	}{
		{"plain directory", grants.Cwd{Dir: "/work/plain"}, true},
		{"repository root", grants.Cwd{Dir: "/work/shop", Applicable: true}, false},
		{"paused repository", grants.Cwd{Dir: pausedCwd}, false},
	} {
		if got := outsideRepository(c.cwd); got != c.want {
			t.Errorf("%s: outsideRepository = %t, want %t", c.name, got, c.want)
		}
	}
}
