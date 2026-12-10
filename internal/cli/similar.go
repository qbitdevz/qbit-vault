package cli

import (
	"sort"
	"strings"

	"github.com/qbitdevz/qbit-vault/internal/vault"
)

// maxSimilar is how many similar stored names one asked name lists.
const maxSimilar = 3

// similarNames returns the stored names that look like name: at most
// maxSimilar, sorted, each once. Names are compared case-insensitively on
// their `_`-separated tokens; two are similar when one's tokens are a suffix
// of the other's (DOKPLOY_URL and TEC5_DEV_DOKPLOY_URL) or both end with the
// same two tokens (DEV_DOKPLOY_URL and PROD_DOKPLOY_URL). A name is never
// similar to itself. Pure: it sees names only, so it cannot leak a value.
func similarNames(name string, stored []string) []string {
	want := tokensOf(name)
	seen := map[string]bool{}
	var out []string
	for _, s := range stored {
		if seen[s] || strings.EqualFold(s, name) || !similarTokens(want, tokensOf(s)) {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	if len(out) > maxSimilar {
		out = out[:maxSimilar]
	}
	return out
}

func tokensOf(name string) []string { return strings.Split(strings.ToLower(name), "_") }

// similarTokens is the rule of S1: one name's tokens are a suffix of the
// other's (the first two clauses), or both names have at least two tokens and
// end with the same two (the third: a ends with the last two tokens of b, so
// `DEV_DOKPLOY_URL` and `PROD_DOKPLOY_URL` match on `DOKPLOY_URL`).
func similarTokens(a, b []string) bool {
	return hasTokenSuffix(a, b) || hasTokenSuffix(b, a) || (len(a) >= 2 && len(b) >= 2 && hasTokenSuffix(a, b[len(b)-2:]))
}

// hasTokenSuffix reports whether suffix is the end of tokens.
func hasTokenSuffix(tokens, suffix []string) bool {
	if len(suffix) > len(tokens) {
		return false
	}
	tail := tokens[len(tokens)-len(suffix):]
	for i := range suffix {
		if tail[i] != suffix[i] {
			return false
		}
	}
	return true
}

// similarSet is, for each name asked, the stored names that look like it and
// the layer text each one is listed under.
type similarSet struct {
	byName map[string][]string // asked name -> similar stored names, sorted
	layers map[string][]string // stored name -> its layer texts ("global", "project <label>"), global first
}

// similarStored finds, for every new name, the stored names visible from cwd
// (the global layer and this repository's layer, as `list` shows them; never
// another project's, a paused layer or one not linked here) that look like
// it. A vault that cannot be listed gives none: it is a hint, never a gate.
func similarStored(v *vault.Vault, cwd string, fresh []*asked) similarSet {
	set := similarSet{byName: map[string][]string{}, layers: map[string][]string{}}
	if len(fresh) == 0 {
		return set
	}
	entries, err := v.List(cwd)
	if err != nil {
		return set
	}
	defer wipeEntries(entries)
	var stored []string
	for _, en := range entries {
		if en.Paused {
			continue
		}
		if _, seen := set.layers[en.Name]; !seen {
			stored = append(stored, en.Name)
		}
		// A name kept in both layers is listed under each: the project entry
		// hides the global one in List, and its flag says it is there.
		if en.OverridesGlobal {
			set.layers[en.Name] = append(set.layers[en.Name], layerText(vault.Global()))
		}
		set.layers[en.Name] = append(set.layers[en.Name], layerText(vault.Layer{Project: en.Layer.Project, Label: oneLine(en.Layer.Label)}))
	}
	for _, a := range fresh {
		if names := similarNames(a.f.Name, stored); len(names) > 0 {
			set.byName[a.f.Name] = names
		}
	}
	return set
}

// shown is the dialog text of name's similar names: "NAME (layer)", one per
// layer the stored name is in, in order.
func (s similarSet) shown(name string) []string {
	var out []string
	for _, n := range s.byName[name] {
		for _, l := range s.layers[n] {
			out = append(out, n+" ("+l+")")
		}
	}
	return out
}

// names is every similar stored name of the request, once each, sorted.
func (s similarSet) names() []string {
	seen := map[string]bool{}
	var out []string
	for _, ns := range s.byName {
		for _, n := range ns {
			if !seen[n] {
				seen[n] = true
				out = append(out, n)
			}
		}
	}
	sort.Strings(out)
	return out
}
