package cli

import (
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/qbitdevz/qbit-vault/internal/audit"
	"github.com/qbitdevz/qbit-vault/internal/grants"
	"github.com/qbitdevz/qbit-vault/internal/refusal"
	"github.com/qbitdevz/qbit-vault/internal/vault"
)

// Aliases (odd/tasks/repeat-requests.md S11, docs/NAMING.md § Aliases): the
// user gives a record another name in its layer; everywhere a name is
// accepted an alias finds the same record, and exec injects the value under
// the name that was asked.

type aliasBody struct {
	OK      bool        `json:"ok"`
	Name    string      `json:"name"`
	Alias   string      `json:"alias"`
	Layer   string      `json:"layer"`
	Project *projectRef `json:"project"`
	// Remote is "synced" or "pending" when the vault syncs.
	Remote string `json:"remote,omitempty"`
}

type unaliasBody struct {
	OK      bool        `json:"ok"`
	Alias   string      `json:"alias"`
	Name    string      `json:"name"`
	Layer   string      `json:"layer"`
	Project *projectRef `json:"project"`
	// GrantsDropped counts the grants stored under the alias that went with
	// it; omitted when none.
	GrantsDropped int `json:"grants_dropped,omitempty"`
	// Remote is "synced" or "pending" when the vault syncs.
	Remote string `json:"remote,omitempty"`
}

// aliasDetail is the audit detail of an alias or an unalias: ALIAS -> NAME.
func aliasDetail(alias, name string) string { return alias + " -> " + name }

// viaAlias is the audit detail of a command that asked for records by names
// (asked[i] is the name that found recs[i]): it says which of those names
// were aliases, "via alias: ALIAS -> NAME[, ...]", and is empty when every
// name asked was the record's own.
func viaAlias(asked []string, recs []vault.Entry) string {
	names := make([]string, len(recs))
	for i, e := range recs {
		names[i] = e.Name
	}
	return viaNames(asked, names)
}

// viaNames is viaAlias for the record names alone: names[i] is the record the
// name asked[i] found, or "" when it found none yet.
func viaNames(asked, names []string) string {
	var pairs []string
	for i, n := range names {
		if i < len(asked) && n != "" && asked[i] != n {
			pairs = append(pairs, aliasDetail(asked[i], n))
		}
	}
	if len(pairs) == 0 {
		return ""
	}
	return "via alias: " + strings.Join(pairs, ", ")
}

func newAlias(g *globals) *cobra.Command {
	var lf layerFlags
	cmd := &cobra.Command{
		Use:   "alias NAME ALIAS [--global|--project]",
		Short: "Give a secret another name in its layer (user-only)",
		Args:  exactArgs("usage: alias NAME ALIAS", 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			name, alias := args[0], args[1]
			if err := lf.validate(); err != nil {
				return err
			}
			if err := checkName(name); err != nil {
				return err
			}
			// ALIAS follows the rules of set and of an injected variable; its
			// text is never echoed.
			if err := checkName(alias); err != nil {
				return err
			}
			if err := checkStartupEnv(alias); err != nil {
				return err
			}
			cwd, err := getwd()
			if err != nil {
				return err
			}
			s, err := g.openSession()
			if err != nil {
				return err
			}
			defer s.close()
			e, err := findEntry(s, name, lf, cwd)
			if err != nil {
				return err
			}
			e.Record.Value.Wipe()
			exists := usageError{alias + " already exists in " + layerName(e.Layer)}
			// Refuse before writing; the vault checks again under its lock.
			taken, err := s.v.NameTaken(e.Layer, alias)
			if err != nil {
				return mapErr(err, alias)
			}
			if taken {
				return exists
			}
			if err := s.v.AddAlias(e.Layer, name, alias); err != nil {
				if isExists(err) {
					return exists
				}
				return mapErr(err, name)
			}
			g.record(cmd.ErrOrStderr(), audit.Record{Event: audit.EventAlias, Names: []string{name}, Layer: auditLayer(e.Layer), Detail: aliasDetail(alias, name)})
			remoteState := g.pushAfterCmd(cmd, s)
			if g.JSON {
				return writeJSON(cmd.OutOrStdout(), aliasBody{OK: true, Name: name, Alias: alias, Layer: layerName(e.Layer), Project: projectOf(e.Layer), Remote: remoteState})
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "%s is now another name of %s (%s)\n", alias, name, layerText(e.Layer))
			return err
		},
	}
	lf.bind(cmd)
	return cmd
}

func newUnalias(g *globals) *cobra.Command {
	var lf layerFlags
	cmd := &cobra.Command{
		Use:   "unalias ALIAS [--global|--project]",
		Short: "Remove an alias of a secret (user-only)",
		Args:  exactArgs("usage: unalias ALIAS", 1),
		RunE: func(cmd *cobra.Command, args []string) error {
			alias := args[0]
			if err := lf.validate(); err != nil {
				return err
			}
			if err := checkName(alias); err != nil {
				return err
			}
			cwd, err := getwd()
			if err != nil {
				return err
			}
			s, err := g.openSession()
			if err != nil {
				return err
			}
			defer s.close()
			// The layer the flags name, else the one ALIAS resolves to from
			// here, exactly as for the other NAME commands.
			var (
				layer vault.Layer
				owner string
			)
			if lf.explicit() {
				if layer, err = lf.pick(cwd); err != nil {
					return err
				}
				owner, err = s.v.RecordName(layer, alias)
			} else {
				var rec vault.Record
				rec, layer, err = s.v.Resolve(alias, cwd)
				rec.Value.Wipe()
				owner = rec.Name
			}
			if err != nil {
				return mapErr(err, alias)
			}
			if owner == alias {
				return usageError{alias + " is a secret, not an alias"}
			}
			name, res, err := s.v.RemoveAliasWithGrants(layer, alias, newGrantsEditor())
			if err != nil {
				return mapErr(err, alias)
			}
			g.noteGrantsReset(cmd.ErrOrStderr(), res.Reset)
			g.record(cmd.ErrOrStderr(), audit.Record{Event: audit.EventUnalias, Names: []string{name}, Layer: auditLayer(layer), Detail: aliasDetail(alias, name)})
			remoteState := g.pushAfterCmd(cmd, s)
			if g.JSON {
				return writeJSON(cmd.OutOrStdout(), unaliasBody{OK: true, Alias: alias, Name: name, Layer: layerName(layer), Project: projectOf(layer), GrantsDropped: res.Changed, Remote: remoteState})
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "removed alias %s of %s (%s)\n", alias, name, layerText(layer))
			return err
		},
	}
	lf.bind(cmd)
	return cmd
}

// exactArgs is an Args check that wants n arguments and says msg otherwise.
func exactArgs(msg string, n int) cobra.PositionalArgs {
	return func(_ *cobra.Command, args []string) error {
		if len(args) != n {
			return usageError{msg}
		}
		return nil
	}
}

// isExists reports whether err is the vault's name-taken refusal.
func isExists(err error) bool { return errors.Is(err, vault.ErrExists) }

// findAsked is findEntry for a name the caller typed or sent: the name of a
// record or one of its aliases. The entry returned is the record's (its Name
// is the record's own, never the alias asked), found in the layer the flags
// name, else the layer the name resolves to from cwd. The caller wipes the
// entry's value.
func findAsked(s *session, asked string, lf layerFlags, cwd string) (vault.Entry, error) {
	var (
		layer vault.Layer
		name  string
		err   error
	)
	if lf.explicit() {
		if layer, err = lf.pick(cwd); err != nil {
			return vault.Entry{}, err
		}
		// RecordName refuses a paused layer, as Resolve does, for a secret
		// name as for an alias.
		if name, err = s.v.RecordName(layer, asked); err != nil {
			return vault.Entry{}, mapErr(err, asked)
		}
	} else {
		var rec vault.Record
		if rec, layer, err = s.v.Resolve(asked, cwd); err != nil {
			return vault.Entry{}, mapErr(err, asked)
		}
		rec.Value.Wipe()
		name = rec.Name
	}
	return findEntry(s, name, layerFlags{global: !layer.Project, project: layer.Project}, cwd)
}

// findAskedToRemove is findAsked for rm: removing narrows access, so a secret
// named in an explicit layer is found even when the layer is paused. Only a
// name that layer does not hold goes on to the alias lookup, which refuses a
// paused layer; any other error is the answer.
func findAskedToRemove(s *session, asked string, lf layerFlags, cwd string) (vault.Entry, error) {
	if lf.explicit() {
		e, err := findEntry(s, asked, lf, cwd)
		var rf refusal.Refusal
		if err == nil || !errors.As(err, &rf) || rf.Type != refusal.UnknownSecret {
			return e, err
		}
	}
	return findAsked(s, asked, lf, cwd)
}

// grantNames are the names a grant of the record may be stored under: its own
// and each of its aliases (a grant is stored under the name it was asked
// with). They are checked in that order. Every one is bound to the record's
// id and layer, so a grant stored under a name that is no longer one of the
// record's, or that now means another record, applies to nothing.
func grantNames(e vault.Entry) []string {
	return append([]string{e.Name}, e.Record.Aliases...)
}

// checkRecord is grants.CheckAt for a record under every name a grant of it
// may be stored under. Grants that are not spent by use go first, so a once
// grant outlives a session grant that already covers the call; a refusal
// carries the explanation of the first name that has one.
func checkRecord(work *grants.Store, e vault.Entry, session string, cwd grants.Cwd, now time.Time) (grants.Decision, bool) {
	names := grantNames(e)
	layer, id, sensitive := e.Layer.Key(), e.Record.ID, e.Record.Sensitive
	if len(names) == 1 {
		return grants.CheckAt(work, e.Name, layer, id, sensitive, session, cwd, now)
	}
	for _, n := range names {
		if gr, _ := grants.LookupAt(work, n, layer, id, sensitive, session, cwd, now); gr != nil && gr.Scope != grants.ScopeOnce {
			return grants.CheckAt(work, n, layer, id, sensitive, session, cwd, now)
		}
	}
	var (
		refused grants.Decision
		mutated bool
	)
	for i, n := range names {
		d, m := grants.CheckAt(work, n, layer, id, sensitive, session, cwd, now)
		mutated = mutated || m
		if d.Allowed {
			return d, mutated
		}
		if i == 0 || refused.Why == grants.WhyNone {
			refused = d
		}
	}
	return refused, mutated
}

// lookupRecord is grants.LookupAt for a record under every name a grant of it
// may be stored under: the best grant (the one checkRecord would use), else
// why one that exists does not apply.
func lookupRecord(st *grants.Store, e vault.Entry, session string, cwd grants.Cwd, now time.Time) (*grants.Grant, grants.Why) {
	rank := map[grants.Scope]int{grants.ScopeProject: 4, grants.ScopeAllProjects: 3, grants.ScopeSession: 2, grants.ScopeOnce: 1}
	var (
		best *grants.Grant
		why  grants.Why
	)
	for _, n := range grantNames(e) {
		gr, w := grants.LookupAt(st, n, e.Layer.Key(), e.Record.ID, e.Record.Sensitive, session, cwd, now)
		if gr != nil && (best == nil || rank[gr.Scope] > rank[best.Scope]) {
			best = gr
		}
		if why == grants.WhyNone {
			why = w
		}
	}
	if best != nil {
		return best, grants.WhyNone
	}
	return nil, why
}

// layeredName is one name of a record together with the layer that record
// lives in.
type layeredName struct{ name, layer string }

// sameRecordNames are the other names of every record that name stands for
// (in layerKey, or in any layer when it is empty): its own name and its
// aliases, name itself left out, each with the layer of its record. It is what
// revoke widens a name to, narrowing access only: a name is revoked only in
// the layer of the record it belongs to, so a record of another layer that
// shares that name keeps its grants. A vault that cannot be read widens
// nothing.
func (s *session) sameRecordNames(name, layerKey string) []layeredName {
	if name == "" {
		return nil
	}
	all, err := s.v.ListAll()
	if err != nil {
		return nil
	}
	defer wipeEntries(all)
	var out []layeredName
	for _, e := range all {
		if layerKey != "" && e.Layer.Key() != layerKey {
			continue
		}
		if e.Name != name && !slices.Contains(e.Record.Aliases, name) {
			continue
		}
		for _, n := range grantNames(e) {
			ln := layeredName{n, e.Layer.Key()}
			if n != name && !slices.Contains(out, ln) {
				out = append(out, ln)
			}
		}
	}
	return out
}

// revokeRecord is revokeGrants of one name widened to the whole record: a
// grant is stored under the name it was asked with (an alias for older
// binaries, the record's own name now), so revoking the secret by its name, or
// by any alias, ends the grants of every name of it. layerKey limits it to one
// layer, as for revokeGrants. It returns how many grants ended.
func (g *globals) revokeRecord(stderr io.Writer, s *session, name, layerKey string) (int, error) {
	n, err := g.revokeGrants(stderr, s, name, layerKey, false, false)
	if err != nil {
		return 0, err
	}
	for _, other := range s.sameRecordNames(name, layerKey) {
		more, err := g.revokeGrants(stderr, s, other.name, other.layer, false, false)
		if err != nil {
			return 0, err
		}
		n += more
	}
	return n, nil
}
