package cli

import (
	"testing"

	"github.com/qbitdevz/qbit-vault/internal/grants"
	"github.com/qbitdevz/qbit-vault/internal/prompt/i18n"
)

// S3.1, S7: the timed answer is never the default, and adding it never
// changes which answer is.
func TestScopeLabelsNeverDefaultToTheTimedAnswer(t *testing.T) {
	all := []grants.Scope{grants.ScopeOnce, grants.ScopeSession, grants.ScopeProject, grants.ScopeAllProjects}
	for mask := 1; mask < 1<<len(all); mask++ {
		var sc []grants.Scope
		for i, x := range all {
			if mask&(1<<i) != 0 {
				sc = append(sc, x)
			}
		}
		menu := dialogAnswers(sc)
		for _, p := range append([]grants.Scope{""}, all...) {
			for _, chose := range []bool{true, false} {
				o, d := scopeLabels(i18n.En, menu, p, chose)
				_, d0 := scopeLabels(i18n.En, sc, p, chose)
				if d < 0 || d >= len(menu) || len(o) != len(menu) || menu[d] != sc[d0] || menu[d] == answerTimedProject {
					t.Errorf("%v proposed=%q chose=%v: default %d", menu, p, chose, d)
				}
			}
		}
	}
}
