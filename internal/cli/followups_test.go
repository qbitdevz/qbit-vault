package cli

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/qbitdevz/qbit-vault/internal/exitcode"
	"github.com/qbitdevz/qbit-vault/internal/exportfile"
	"github.com/qbitdevz/qbit-vault/internal/prompt/i18n"
	"github.com/qbitdevz/qbit-vault/internal/secret"
)

// T10 (odd/tasks/repeat-requests.md): follow-ups of T6 (rename) and T8
// (aliases): canonical grants, commands that take an alias, usage history
// kept by rename, the rename question in the dialog language.

// ---- 5. rename keeps the usage history ----

func TestRenameKeepsTheLastUseHistory(t *testing.T) {
	w := newExecWorld(t)
	w.setSecret("OLD_KEY", alVal, "--global")
	w.setSecret("OTHER_KEY", alVal+"o", "--global")
	w.grantTo(sessA, "OLD_KEY", "session")
	w.mustRun("", execArgs(sessA, []string{"OLD_KEY"}, child(t, "args", "", 0))...)
	_, before, _ := w.run("", "--json", "describe", "OLD_KEY")
	var b struct {
		LastUsedAt string `json:"last_used_at"`
		LastOKAt   string `json:"last_ok_at"`
		LastExit   *int   `json:"last_exit_code"`
	}
	if err := json.Unmarshal([]byte(before), &b); err != nil || b.LastUsedAt == "" || b.LastOKAt == "" || b.LastExit == nil {
		t.Fatalf("no use recorded: %v %s", err, before)
	}

	w.mustRun("", "rename", "OLD_KEY", "NEW_KEY", "--yes")
	_, after, _ := w.run("", "--json", "describe", "NEW_KEY")
	got := b
	got.LastUsedAt, got.LastOKAt, got.LastExit = "", "", nil
	if err := json.Unmarshal([]byte(after), &got); err != nil || got.LastUsedAt != b.LastUsedAt || got.LastOKAt != b.LastOKAt || got.LastExit == nil || *got.LastExit != *b.LastExit {
		t.Fatalf("the history changed: %v\n got %s\nwant used=%s ok=%s exit=%d", err, after, b.LastUsedAt, b.LastOKAt, *b.LastExit)
	}
	if _, out, _ := w.run("", "describe", "NEW_KEY"); !strings.Contains(out, "last used:   "+b.LastUsedAt) {
		t.Fatalf("human describe lost the history: %s", out)
	}
	// A rename of a record never used adds nothing, and the neighbour keeps its (empty) history.
	w.mustRun("", "rename", "OTHER_KEY", "OTHER_NEW", "--yes")
	if _, out, _ := w.run("", "--json", "describe", "OTHER_NEW"); strings.Contains(out, "last_used_at") {
		t.Fatalf("a history appeared from nowhere: %s", out)
	}
	// The renamed record is used again: one history, continuing.
	w.grantTo(sessA, "NEW_KEY", "session")
	w.mustRun("", execArgs(sessA, []string{"NEW_KEY"}, child(t, "args", "", 0))...)
	if _, out, _ := w.run("", "--json", "describe", "NEW_KEY"); !strings.Contains(out, `"last_used_at"`) {
		t.Fatalf("after another use: %s", out)
	}
}

// ---- 6. the rename question follows the dialog language ----

func TestRenameQuestionFollowsTheDialogLanguage(t *testing.T) {
	w := newWorld(t)
	w.mustRun(fxVal, "set", "OLD_KEY", "--global", "--stdin")
	f := withBackend(t, answers(no()))
	env := map[string]string{i18n.EnvLocale: "es"}
	if code, _, _ := run(t, env, "--home", w.home, "rename", "OLD_KEY", "NEW_KEY"); code == exitcode.OK {
		t.Fatal("a declined rename succeeded")
	}
	if q := f.Calls[0].Q; q != "¿Renombrar OLD_KEY a NEW_KEY en todos los proyectos? Sus permisos terminan." {
		t.Errorf("Spanish question=%q", q)
	}
	f = withBackend(t, answers(no()))
	run(t, nil, "--home", w.home, "rename", "OLD_KEY", "NEW_KEY")
	if q := f.Calls[0].Q; q != "Rename OLD_KEY to NEW_KEY in all projects? Its permissions end." {
		t.Errorf("English question=%q", q)
	}
	w.inRepo()
	w.mustRun(fxVal, "set", "P_KEY", "--project", "--stdin")
	f = withBackend(t, answers(no()))
	run(t, env, "--home", w.home, "rename", "P_KEY", "Q_KEY")
	if q := f.Calls[0].Q; q != "¿Renombrar P_KEY a Q_KEY en proyecto shop-api? Sus permisos terminan." {
		t.Errorf("Spanish project question=%q", q)
	}
	if w.value("OLD_KEY") != fxVal {
		t.Fatal("a declined rename changed the vault")
	}
}

// ---- 8. aliases are scrubbed from the inherited environment (THREAT_MODEL L6) ----

func TestExecScrubsAliasesFromTheInheritedEnvironment(t *testing.T) {
	w := aliasWorld(t)
	w.setSecret("OTHER_KEY", alVal+"o", "--global")
	w.grantTo(sessA, "OTHER_KEY", "session")
	w.grantTo(sessA, alReal, "session")
	t.Setenv(alName, "STALE_PARENT_VALUE")
	t.Setenv(alReal, "STALE_PARENT_VALUE")
	env := child(t, "env", alName+","+alReal+",OTHER_KEY", 0)
	// A command that asks for another record: neither the alias nor the name
	// of the aliased one reaches it from the parent's environment.
	code, out, errs := w.run("", execArgs(sessA, []string{"OTHER_KEY"}, env)...)
	if code != 0 || nl(out) != alName+"=<unset>\n"+alReal+"=<unset>\nOTHER_KEY=...456789o\n" {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	// Asking for the record by its name injects that one only, never the alias.
	code, out, _ = w.run("", execArgs(sessA, []string{alReal}, env)...)
	if code != 0 || !strings.HasPrefix(nl(out), alName+"=<unset>\n"+alReal+"=...3456789\n") {
		t.Fatalf("by name: code=%d out=%q", code, out)
	}
	noFixtures(t, "exec", out+errs)
	if strings.Contains(out+errs, "STALE_PARENT_VALUE") {
		t.Fatal("the parent's value reached the output")
	}
}

// ---- 9. import --from-export refuses the names that change how a child starts ----

// sealedExport writes an export file holding one record, as a file made by
// something other than `export` could (the passphrase is fxExport).
func sealedExport(t *testing.T, name string, aliases ...string) string {
	t.Helper()
	p := exportfile.Payload{Layers: []exportfile.Layer{{Records: []exportfile.Record{{
		Name: name, Value: []byte(alVal), Aliases: aliases, Binaries: []string{}, Hosts: []string{},
		CreatedAt: "2026-01-01T00:00:00Z", UpdatedAt: "2026-01-01T00:00:00Z",
	}}}}}
	data, err := exportfile.Seal(secret.New("export passphrase", []byte(fxExport)), p, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	file := exportFile(t)
	if err := exportfile.Write(file, data, false); err != nil {
		t.Fatal(err)
	}
	return file
}

func TestImportFromExportRefusesAStartupNameAsAnAliasOrAName(t *testing.T) {
	for _, tt := range []struct{ name, record string }{
		{"alias LD_PRELOAD", "SAFE_KEY"}, {"alias PATH", "SAFE_KEY"}, {"alias DYLD_INSERT_LIBRARIES", "SAFE_KEY"},
		{"record LD_PRELOAD", "LD_PRELOAD"}, {"record PATH", "PATH"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			bad := strings.Fields(tt.name)[1]
			var file string
			if strings.HasPrefix(tt.name, "alias") {
				file = sealedExport(t, tt.record, bad)
			} else {
				file = sealedExport(t, bad)
			}
			n := newBareWorld(t)
			n.mustRun("", "init")
			n.setSecret("EXISTING_KEY", alVal+"n", "--global")
			before, snap := n.vaultBytes(), n.snapshot()
			withBackend(t, answers(val(fxExport)))
			code, out, errs := n.run("", "import", "--from-export", file, "--yes")
			if code != exitcode.Usage || out != "" || errs != usageErr(startupMsg(bad)) {
				t.Fatalf("code=%d out=%q err=%q", code, out, errs)
			}
			if n.vaultBytes() != before || n.snapshot() != snap {
				t.Fatal("a refused import changed the vault")
			}
			noFixtures(t, "import", out+errs)
		})
	}
}

// ---- 10. mv and an alias that clashes in the target layer ----

func TestMvRefusesAnAliasClashBeforeAnyQuestion(t *testing.T) {
	tests := []struct {
		name  string
		setup func(w *world) // runs inside the repository: the target layer is the project
		clash string
	}{
		{"an alias that is a secret of the target", func(w *world) { w.setSecret(alName, alVal+"p", "--project") }, alName},
		{"an alias of another record of the target", func(w *world) {
			w.setSecret("OTHER_KEY", alVal+"p", "--project")
			w.mustRun("", "alias", "OTHER_KEY", alName, "--project")
		}, alName},
		{"the name is an alias of the target", func(w *world) {
			w.setSecret("OTHER_KEY", alVal+"p", "--project")
			w.mustRun("", "alias", "OTHER_KEY", alReal, "--project")
		}, alReal},
	}
	for _, tt := range tests {
		for _, flags := range [][]string{nil, {"--yes"}} {
			t.Run(tt.name+" "+strings.Join(flags, ""), func(t *testing.T) {
				w := aliasWorld(t)
				w.inRepo()
				tt.setup(w)
				before, vaultBefore := w.snapshot(), w.vaultBytes()
				f := withBackend(t, answers(yes()))
				code, out, errs := w.run("", append([]string{"mv", alReal, "--to", "project"}, flags...)...)
				if code != exitcode.Usage || out != "" || errs != usageErr(tt.clash+" already exists in project") {
					t.Fatalf("code=%d out=%q err=%q", code, out, errs)
				}
				if len(f.Calls) != 0 {
					t.Fatalf("asked: %+v", f.Calls)
				}
				if w.snapshot() != before || w.vaultBytes() != vaultBefore {
					t.Fatal("a refused mv changed the vault")
				}
			})
		}
	}
}
