package cli

import (
	"bytes"
	"errors"
	"io"
	"sort"
	"strings"

	"github.com/spf13/cobra"
	"golang.org/x/crypto/ssh"

	"github.com/qbitdevz/qbit-vault/internal/vault"
)

// ssh-list (odd/tasks/ssh-keys.md S3): the SSH keys stored in the vault, never
// a value. A record is an SSH key when its value parses as a private key; the
// value is read only to be parsed and is wiped with its entry. What is shown is
// public: the type, the SHA-256 fingerprint, the comment and the public line.

type sshListEntry struct {
	Name        string      `json:"name"`
	Layer       string      `json:"layer"`
	Project     *projectRef `json:"project"`
	Type        string      `json:"type"`
	Fingerprint string      `json:"fingerprint"`
	Comment     string      `json:"comment"`
	PublicName  *string     `json:"public_name"`
	PublicKey   string      `json:"public_key"`
	// Grant says whether a grant applies here: the one exec would accept for
	// this record from the current directory and --session (as secret_list's
	// grant for the agent), not merely whether a live grant exists.
	Grant bool `json:"grant"`
}

type sshListBody struct {
	OK   bool           `json:"ok"`
	Keys []sshListEntry `json:"keys"`
}

func newSSHList(g *globals) *cobra.Command {
	var layer string
	cmd := &cobra.Command{
		Use:   "ssh-list [--layer here|global|project|all]",
		Short: "List the SSH keys in the vault: type, fingerprint, public name (never the key)",
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			// The layers are chosen as list chooses them.
			switch layer {
			case "here", "global", "project", "all":
			default:
				return usageError{"invalid --layer: must be here, global, project or all"}
			}
			cwd, err := getwd()
			if err != nil {
				return err
			}
			cur, perr := vault.ProjectLayer(cwd)
			if perr != nil && !errors.Is(perr, vault.ErrNoProject) {
				return mapErr(perr, "")
			}
			if layer == "project" && perr != nil {
				return mapErr(perr, "")
			}
			s, err := g.openSession()
			if err != nil {
				return err
			}
			defer s.close()
			g.pullBeforeCmd(cmd, s)

			all, err := s.v.ListAll()
			if err != nil {
				return mapErr(err, "")
			}
			defer wipeEntries(all)
			entries := all
			if layer == "here" {
				if entries, err = s.v.List(cwd); err != nil {
					return mapErr(err, "")
				}
				defer wipeEntries(entries)
			}
			// NAME_PUB of a key lives in the layer of the key.
			pubs := map[string]vault.Entry{}
			for _, e := range all {
				pubs[e.Layer.Key()+"\x00"+e.Name] = e
			}
			var keys []sshListEntry
			var shown []vault.Entry
			for _, e := range entries {
				switch layer {
				case "global":
					if e.Layer.Project {
						continue
					}
				case "project":
					if !sameLayer(e.Layer, cur) {
						continue
					}
				}
				text := e.Record.Value.Reveal()
				info, raw, ok := parseSSHKey(text)
				clear(text)
				if !ok {
					continue
				}
				wipeRawKey(raw)
				k := sshListEntry{
					Name: e.Name, Layer: layerName(e.Layer), Project: projectOf(e.Layer),
					Type: info.typ, Fingerprint: info.fingerprint, Comment: info.comment,
					PublicKey: sshPublicLine(info.pub, info.comment),
				}
				if p, ok := pubs[e.Layer.Key()+"\x00"+e.Name+sshPubSuffix]; ok {
					name := p.Name
					k.PublicName = &name
					if line, ok := storedPublicLine(p, info.pub); ok {
						k.PublicKey = line
					}
				}
				keys = append(keys, k)
				shown = append(shown, e)
			}
			if len(keys) > 0 {
				store, _, err := g.activeGrants(cmd.ErrOrStderr(), s)
				if err != nil {
					return err
				}
				// A grant that applies from here, for this session, as secret_list
				// says it for the agent (the predicate exec uses, never consumed).
				here, err := grantCwdOf(s.v, cwd)
				if err != nil {
					return mapErr(err, "")
				}
				now := clock()
				for i, e := range shown {
					gr, _ := lookupRecord(store, e, g.Session, here, now)
					keys[i].Grant = gr != nil
				}
			}
			order := make([]int, len(keys))
			for i := range order {
				order[i] = i
			}
			sort.SliceStable(order, func(a, b int) bool {
				x, y := shown[order[a]], shown[order[b]]
				if x.Layer.Project != y.Layer.Project {
					return !x.Layer.Project
				}
				if x.Layer.Label != y.Layer.Label {
					return x.Layer.Label < y.Layer.Label
				}
				if x.Layer.Root != y.Layer.Root {
					return x.Layer.Root < y.Layer.Root
				}
				return x.Name < y.Name
			})
			sorted := make([]sshListEntry, 0, len(keys))
			sortedLayers := make([]vault.Layer, 0, len(keys))
			for _, i := range order {
				sorted = append(sorted, keys[i])
				sortedLayers = append(sortedLayers, shown[i].Layer)
			}
			out := cmd.OutOrStdout()
			if g.JSON {
				if sorted == nil {
					sorted = []sshListEntry{}
				}
				return writeJSON(out, sshListBody{OK: true, Keys: sorted})
			}
			_, err = io.WriteString(out, sshListTable(sorted, sortedLayers))
			return err
		},
	}
	cmd.Flags().StringVar(&layer, "layer", "here", "which layers to show: here, global, project or all")
	return cmd
}

// storedPublicLine is the value of NAME_PUB when it is the public line of pub
// (so what is listed is what the user stored, comment included).
func storedPublicLine(p vault.Entry, pub ssh.PublicKey) (string, bool) {
	raw := p.Record.Value.Reveal()
	defer clear(raw)
	got, _, _, _, err := ssh.ParseAuthorizedKey(bytes.TrimSpace(raw))
	if err != nil || !bytes.Equal(got.Marshal(), pub.Marshal()) {
		return "", false
	}
	return oneLine(string(bytes.TrimSpace(raw))), true
}

// sshListTable renders the keys: every column but the last padded to its
// widest cell, the comment last. Nothing found is a line saying so.
func sshListTable(keys []sshListEntry, layers []vault.Layer) string {
	if len(keys) == 0 {
		return "no SSH keys\n"
	}
	dash := func(s string) string {
		if s = oneLine(s); s == "" {
			return "-"
		}
		return s
	}
	rows := [][7]string{{"NAME", "LAYER", "TYPE", "FINGERPRINT", "PUBLIC", "GRANT", "COMMENT"}}
	for i, k := range keys {
		pub, grant := "-", "no"
		if k.PublicName != nil {
			pub = *k.PublicName
		}
		if k.Grant {
			grant = "yes"
		}
		rows = append(rows, [7]string{k.Name, oneLine(layerText(layers[i])), k.Type, k.Fingerprint, pub, grant, dash(k.Comment)})
	}
	var w [6]int
	for _, r := range rows {
		for i := range w {
			w[i] = max(w[i], len(r[i]))
		}
	}
	var b strings.Builder
	for _, r := range rows {
		cells := make([]string, 0, 7)
		for i := range w {
			cells = append(cells, r[i]+strings.Repeat(" ", w[i]-len(r[i])))
		}
		cells = append(cells, r[6])
		b.WriteString(strings.TrimRight(strings.Join(cells, "  "), " ") + "\n")
	}
	return b.String()
}
