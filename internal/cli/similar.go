package cli

import (
	"slices"
	"sort"
	"strings"
	"unicode"

	"github.com/qbitdevz/qbit-vault/internal/vault"
)

// maxSimilar is how many similar stored names one asked name lists, and how
// many secrets of other projects it is offered.
const maxSimilar = 3

// storedName is a stored name and the description its owner wrote: what the
// similarity rule looks at. It never holds a value.
type storedName struct{ Name, Description string }

// similarNames returns the stored names that look like name: at most
// maxSimilar, sorted, each once. Names are compared case-insensitively on
// their `_`-separated tokens; two are similar when one's tokens are a suffix
// of the other's (DOKPLOY_URL and TEC5_DEV_DOKPLOY_URL) or both end with the
// same two tokens (DEV_DOKPLOY_URL and PROD_DOKPLOY_URL). A name is never
// similar to itself. Pure: it sees names only, so it cannot leak a value.
func similarNames(name string, stored []string) []string {
	sn := make([]storedName, len(stored))
	for i, s := range stored {
		sn[i] = storedName{Name: s}
	}
	var out []string
	for _, s := range similarStoredNames(name, sn) {
		out = append(out, s.Name)
	}
	return out
}

// similarStoredNames is similarNames over names that carry a description: the
// same rule, plus the abbreviation rule (similarByAbbreviation) that the
// description makes possible. A name equal to name is skipped: here it would
// resolve. Sorted by name, each name once, at most maxSimilar.
func similarStoredNames(name string, stored []storedName) []storedName {
	want := tokensOf(name)
	seen := map[string]bool{}
	var out []storedName
	for _, s := range stored {
		if seen[s.Name] {
			continue
		}
		if strings.EqualFold(s.Name, name) || (!similarTokens(want, tokensOf(s.Name)) && !similarByAbbreviation(want, tokensOf(s.Name), s.Description)) {
			continue
		}
		seen[s.Name] = true
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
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

// similarByAbbreviation is the rule that reads a stored name through its
// description (odd/tasks/agent-guidance.md S3): a token of the stored name that
// abbreviates a word of its description (CF in "Cloudflare API token") is read
// as that word, and then the names are similar when
//   - the usual rule (similarTokens) holds on the expanded name:
//     CLOUDFLARE_API_TOKEN and CF_API_TOKEN, or
//   - the expanded word is a token of the asked name and both names end with the
//     same token: CLOUDFLARE_TOKEN and CF_API_TOKEN (not CLOUDFLARE_API_KEY).
//
// A word is abbreviated by a shorter token of two letters or more that starts
// with the same letter and whose letters appear in it in order (CF: C-loud-F-lare).
// Pure and deterministic: a description that names no service changes nothing.
func similarByAbbreviation(want, have []string, description string) bool {
	words := descriptionWords(description)
	for i, tok := range have {
		for _, w := range words {
			if !abbreviates(tok, w) {
				continue
			}
			expanded := slices.Clone(have)
			expanded[i] = w
			if similarTokens(want, expanded) {
				return true
			}
			if i < len(have)-1 && slices.Contains(want, w) && len(want) >= 2 && want[len(want)-1] == have[len(have)-1] {
				return true
			}
		}
	}
	return false
}

// descriptionWords are the lower-case words of three letters or digits or more
// of a description, once each.
func descriptionWords(description string) []string {
	var out []string
	for _, w := range strings.FieldsFunc(strings.ToLower(description), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }) {
		if len(w) >= 3 && !slices.Contains(out, w) {
			out = append(out, w)
		}
	}
	return out
}

// abbreviates reports whether tok is a shorter form of word: at least two
// letters, the same first letter, and its letters in order inside word.
func abbreviates(tok, word string) bool {
	if len(tok) < 2 || len(tok) >= len(word) || tok[0] != word[0] {
		return false
	}
	i := 0
	for j := 0; j < len(word) && i < len(tok); j++ {
		if word[j] == tok[i] {
			i++
		}
	}
	return i == len(tok)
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

// candidate is a stored entry the request dialog offers in place of a new
// value. It never holds a value.
type candidate struct {
	name string
	desc string
	// layer is where it is stored: a layer visible here, or another project's.
	layer vault.Layer
	// other marks an entry of another project's layer: picking it moves it to
	// the global layer.
	other     bool
	sensitive bool
	binaries  []string
	// aliases are the other names of an entry of another project: they move
	// with it.
	aliases []string
}

// similarSet is, for each name asked, what is already stored that may be it.
type similarSet struct {
	byName map[string][]string    // asked name -> similar names visible here, sorted
	cands  map[string][]candidate // asked name -> candidates: visible here first, then other projects'
}

// similarStored finds, for every new name, what is stored that looks like it:
// the stored names visible from cwd (the global layer and this repository's
// layer, as `list` shows them; never a paused layer or one not linked here) and
// the entries of other projects' layers (vault.OtherProjectRecords), by the same
// rule. A vault that cannot be listed gives none: it is a hint, never a gate.
func similarStored(v *vault.Vault, cwd string, fresh []*asked) similarSet {
	set := similarSet{byName: map[string][]string{}, cands: map[string][]candidate{}}
	if len(fresh) == 0 {
		return set
	}
	if entries, err := v.List(cwd); err == nil {
		set.addVisible(entries, fresh)
		wipeEntries(entries)
	}
	if others, err := v.OtherProjectRecords(cwd); err == nil {
		// An entry whose move is certain to be refused is not offered.
		set.addOthers(others, fresh, func(o vault.OtherProjectRecord) bool { return moveBlocked(v, cwd, o.Name, o.Layer) == nil })
	}
	return set
}

// addVisible adds the stored names visible here that look like each new name.
// A name kept in both layers resolves to the project one, which is the one
// offered.
func (s similarSet) addVisible(entries []vault.Entry, fresh []*asked) {
	byName := map[string]vault.Entry{}
	var stored []storedName
	for _, en := range entries {
		if en.Paused {
			continue
		}
		if _, seen := byName[en.Name]; !seen {
			stored = append(stored, storedName{Name: en.Name, Description: en.Record.Description})
		}
		byName[en.Name] = en
	}
	for _, a := range fresh {
		for _, sn := range similarStoredNames(a.f.Name, stored) {
			en := byName[sn.Name]
			s.byName[a.f.Name] = append(s.byName[a.f.Name], sn.Name)
			s.cands[a.f.Name] = append(s.cands[a.f.Name], candidate{name: sn.Name, desc: sn.Description,
				layer:     vault.Layer{Project: en.Layer.Project, Root: en.Layer.Root, Label: oneLine(en.Layer.Label)},
				sensitive: en.Record.Sensitive, binaries: en.Record.Binaries})
		}
	}
}

// addOthers adds the entries of other projects that look like each new name,
// or have its very name (it does not resolve here), when movable says its move
// to the global layer can happen.
func (s similarSet) addOthers(others []vault.OtherProjectRecord, fresh []*asked, movable func(vault.OtherProjectRecord) bool) {
	for _, a := range fresh {
		want := tokensOf(a.f.Name)
		n := 0
		for _, o := range others {
			if n == maxSimilar {
				break
			}
			have := tokensOf(o.Name)
			if !strings.EqualFold(o.Name, a.f.Name) && !similarTokens(want, have) && !similarByAbbreviation(want, have, o.Description) {
				continue
			}
			if !movable(o) {
				continue
			}
			n++
			l := o.Layer
			l.Label = oneLine(l.Label)
			s.cands[a.f.Name] = append(s.cands[a.f.Name], candidate{name: o.Name, desc: o.Description, layer: l, other: true,
				sensitive: o.Sensitive, binaries: o.Binaries, aliases: o.Aliases})
		}
	}
}

// names is every similar stored name visible here of the request, once each,
// sorted: what the agent is told after a decline (it sees them in `list`).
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
