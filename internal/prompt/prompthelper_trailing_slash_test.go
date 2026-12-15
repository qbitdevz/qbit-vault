package prompt

import (
	"strings"
	"testing"
)

// A trailing slash on a link target ("real/") makes the system answer
// ENOTDIR for a file, so the walk refuses it too; "real/." the same. On a
// directory it stays fine, in a link target or in the middle of a path.
func TestHelperLinkTargetTrailingSlash(t *testing.T) {
	dir := "/usr/local/libexec/qbit-vault"
	for _, target := range []string{"real/", "real/.", "real//", dir + "/real/", "../qbit-vault/real/./"} {
		t.Run(target, func(t *testing.T) {
			f := withHelperAt(fakeFiles{}, dir+"/real")
			f.links[firstHelper] = target
			e := helperEnvOf("linux", nil, f)
			p := probeHelper(e)
			if p.state != helperUnsafe || !strings.Contains(p.reason, "is not a directory") || p.exec != "" {
				t.Fatalf("probe %+v", p)
			}
			if b, err := SelectWith(e); err != nil || b.Name() != "tty" {
				t.Fatalf("selected %v, %v", b, err)
			}
		})
	}
	// An ordinary directory with a trailing slash stays fine, in a link
	// target or in a middle of a path.
	f := withHelperAt(withHelperAt(fakeFiles{}, firstHelper), "/opt/v/prompt-helper")
	f.links[dir] = "/opt/v/"
	delete(f.facts, dir)
	delete(f.facts, firstHelper)
	if p := probeHelper(helperEnvOf("linux", nil, f)); p.state != helperSafe || p.exec != "/opt/v/prompt-helper" {
		t.Fatalf("link to a directory with a slash: %+v", p)
	}
	g := withHelperAt(withHelperAt(fakeFiles{}, firstHelper), "/opt/v/prompt-helper")
	g.links[firstHelper] = "/opt/./v/./prompt-helper"
	if p := probeHelper(helperEnvOf("linux", nil, g)); p.state != helperSafe || p.exec != "/opt/v/prompt-helper" {
		t.Fatalf("dots in a target: %+v", p)
	}
}
