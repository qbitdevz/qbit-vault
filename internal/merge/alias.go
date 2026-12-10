package merge

import (
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"
)

// Aliases (docs/STORAGE.md § Aliases). A record carries its aliases in an
// "aliases" array, which the merge treats like any other field of the record:
// the record that changed wins, and a record changed on both sides is the
// usual conflict. What no record-by-record merge can see is two records that
// each took the same alias on different devices, or an alias that the other
// device took as the name of a new secret. In one layer a name stands for one
// record, so the merge removes the alias from every record that claims it
// (no record keeps a name another one has too: an agent asking for it gets
// unknown_secret, never the other record's value) and reports it in
// Body.AliasesDropped. The rule reads only the merged records, so every device
// reaches the same result whichever side it calls local. Each record that
// loses an alias gets a clock one step above its own, so the removal is a
// change that the other devices take instead of restoring the old record.

// AliasDrop is one alias the merge removed: the layer ("global" or
// "project/<id>"), the alias, and the records that claimed it, sorted.
type AliasDrop struct {
	Layer   string
	Alias   string
	Records []string
}

// aliasesOf reads the aliases of r.
func aliasesOf(r Record) []string {
	var a []string
	_ = json.Unmarshal(r["aliases"], &a)
	return a
}

// dropClashingAliases removes, in every layer of out, the aliases that are a
// secret name or belong to more than one record. device stamps the records it
// rewrites. The records it changes are copies: the maps it was given as
// inputs to Merge are never written.
func dropClashingAliases(out *Body, device string) []AliasDrop {
	var drops []AliasDrop
	layers := map[string]map[string]Record{"global": out.Global}
	for id, p := range out.Projects {
		layers["project/"+id] = p.Secrets
	}
	names := make([]string, 0, len(layers))
	for l := range layers {
		names = append(names, l)
	}
	sort.Strings(names)
	for _, layer := range names {
		drops = append(drops, dropInLayer(layer, layers[layer], device)...)
	}
	return drops
}

func dropInLayer(layer string, secrets map[string]Record, device string) []AliasDrop {
	claims := map[string][]string{} // alias -> record names
	for name, r := range secrets {
		for _, a := range aliasesOf(r) {
			if !slices.Contains(claims[a], name) {
				claims[a] = append(claims[a], name)
			}
		}
	}
	var drops []AliasDrop
	gone := map[string]map[string]bool{} // record -> aliases to remove
	for alias, owners := range claims {
		_, isSecret := secrets[alias]
		if !isSecret && len(owners) < 2 {
			continue
		}
		sort.Strings(owners)
		drops = append(drops, AliasDrop{Layer: layer, Alias: alias, Records: owners})
		for _, o := range owners {
			if gone[o] == nil {
				gone[o] = map[string]bool{}
			}
			gone[o][alias] = true
		}
	}
	for name, aliases := range gone {
		r := secrets[name]
		kept := slices.DeleteFunc(slices.Clone(aliasesOf(r)), func(a string) bool { return aliases[a] })
		next := Record{}
		for k, v := range r {
			next[k] = v
		}
		if len(kept) == 0 {
			delete(next, "aliases")
		} else {
			raw, _ := json.Marshal(kept)
			next["aliases"] = raw
		}
		clock, _ := json.Marshal(stepClock(r.HLC(), device))
		next["hlc"] = clock
		secrets[name] = next
	}
	sort.Slice(drops, func(i, j int) bool { return drops[i].Alias < drops[j].Alias })
	return drops
}

// stepClock is the clock one counter step above h, written by device. A record
// with no readable clock gets counter 1 at millisecond 0, which any real
// change outranks.
func stepClock(h, device string) string {
	ms, ctr, _ := parse(h)
	return fmt.Sprintf("%013d.%d@%s", ms, ctr+1, strings.TrimSpace(device))
}
