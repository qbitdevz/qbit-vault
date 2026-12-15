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

// sshListed is one key to list: what is shown, its layer, and the entry it
// came from (for the grant lookup; wiped with the others by the caller).
type sshListed struct {
	out   sshListEntry
	layer vault.Layer
	entry vault.Entry
}

// layerNameKey is the index of a record in a map built over several layers.
func layerNameKey(l vault.Layer, name string) string { return l.Key() + "\x00" + name }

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
			switch {
			case perr != nil && !errors.Is(perr, vault.ErrNoProject):
				return mapErr(perr, "") // the repository could not be read
			case perr != nil && layer == "project":
				return mapErr(perr, "") // --layer project outside a repository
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
				pubs[layerNameKey(e.Layer, e.Name)] = e
			}
			var listed []sshListed
			for _, e := range entries {
				switch {
				case layer == "global" && e.Layer.Project:
					continue
				case layer == "project" && !sameLayer(e.Layer, cur):
					continue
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
				if p, ok := pubs[layerNameKey(e.Layer, e.Name+sshPubSuffix)]; ok {
					name := p.Name
					k.PublicName = &name
					if line, ok := storedPublicLine(p, info.pub); ok {
						k.PublicKey = line
					}
				}
				listed = append(listed, sshListed{out: k, layer: e.Layer, entry: e})
			}
			if len(listed) > 0 {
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
				for i := range listed {
					gr, _ := lookupRecord(store, listed[i].entry, g.Session, here, now)
					listed[i].out.Grant = gr != nil
				}
			}
			sort.SliceStable(listed, func(a, b int) bool {
				x, y := listed[a], listed[b]
				if x.layer.Project != y.layer.Project {
					return !x.layer.Project // global first
				}
				if x.layer.Label != y.layer.Label {
					return x.layer.Label < y.layer.Label
				}
				if x.layer.Root != y.layer.Root {
					return x.layer.Root < y.layer.Root
				}
				return x.out.Name < y.out.Name
			})
			out := cmd.OutOrStdout()
			if g.JSON {
				keys := make([]sshListEntry, len(listed)) // [] and not null when there are none
				for i, l := range listed {
					keys[i] = l.out
				}
				return writeJSON(out, sshListBody{OK: true, Keys: keys})
			}
			_, err = io.WriteString(out, sshListTable(listed))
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

// sshListColumns is how many columns the table has: NAME, LAYER, TYPE,
// FINGERPRINT, PUBLIC, GRANT and COMMENT. The last, the comment, is not padded.
const sshListColumns = 7

// sshListTable renders the keys: every column but the last padded to its
// widest cell, two spaces between, no trailing spaces, the comment last.
// Nothing found is a line saying so.
func sshListTable(keys []sshListed) string {
	if len(keys) == 0 {
		return "no SSH keys\n"
	}
	dash := func(s string) string {
		if s = oneLine(s); s == "" {
			return "-"
		}
		return s
	}
	rows := [][sshListColumns]string{{"NAME", "LAYER", "TYPE", "FINGERPRINT", "PUBLIC", "GRANT", "COMMENT"}}
	for _, l := range keys {
		k := l.out
		pub, grant := "-", "no"
		if k.PublicName != nil {
			pub = *k.PublicName
		}
		if k.Grant {
			grant = "yes"
		}
		rows = append(rows, [sshListColumns]string{k.Name, oneLine(layerText(l.layer)), k.Type, k.Fingerprint, pub, grant, dash(k.Comment)})
	}
	var width [sshListColumns - 1]int // the last column is not padded
	for _, r := range rows {
		for i := range width {
			width[i] = max(width[i], len(r[i]))
		}
	}
	var b strings.Builder
	for _, r := range rows {
		cells := make([]string, 0, sshListColumns)
		for i := range width {
			cells = append(cells, r[i]+strings.Repeat(" ", width[i]-len(r[i])))
		}
		cells = append(cells, r[sshListColumns-1])
		b.WriteString(strings.TrimRight(strings.Join(cells, "  "), " ") + "\n")
	}
	return b.String()
}
