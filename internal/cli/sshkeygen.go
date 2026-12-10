package cli

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"

	"github.com/spf13/cobra"
	"golang.org/x/crypto/ssh"

	"github.com/qbitdevz/qbit-vault/internal/audit"
	"github.com/qbitdevz/qbit-vault/internal/secret"
	"github.com/qbitdevz/qbit-vault/internal/vault"
)

// ssh-keygen (odd/tasks/ssh-keygen.md): an Ed25519 key pair generated in memory
// and stored as NAME (the private key) and NAME_PUB (the public key line). The
// private key lives in a secret.Secret from the moment it is encoded; the byte
// slices around it are wiped, and no output carries it.

const (
	sshKeyDesc    = "SSH private key (ed25519)"
	sshPubSuffix  = "_PUB"
	sshPubHint    = "add it to the server's ~/.ssh/authorized_keys, or to GitHub/Dokploy as a deploy key"
	sshCommentMax = 256
)

type sshKeygenBody struct {
	OK          bool   `json:"ok"`
	Name        string `json:"name"`
	PublicName  string `json:"public_name"`
	Layer       string `json:"layer"`
	PublicKey   string `json:"public_key"`
	Fingerprint string `json:"fingerprint"`
	// Remote is "synced" or "pending" when the vault syncs.
	Remote string `json:"remote,omitempty"`
}

// sshPair is a generated key pair: the private key as a Secret, the public key
// line with its comment, and the SHA-256 fingerprint of the public key.
type sshPair struct {
	private     secret.Secret
	public      string
	fingerprint string
}

// checkSSHComment refuses a comment that would break the one-line public key
// or the private key's comment field. The text is never echoed.
func checkSSHComment(c string) error {
	for _, r := range c {
		if unicode.IsControl(r) {
			return usageError{"--comment cannot hold line breaks or control characters"}
		}
	}
	if len(c) > sshCommentMax {
		return usageError{fmt.Sprintf("--comment is longer than %d bytes", sshCommentMax)}
	}
	return nil
}

// generateSSHPair makes an Ed25519 key pair with crypto/rand and encodes the
// private key in the OpenSSH format, without a passphrase. Every byte slice it
// holds is wiped before it returns; the error text never carries key material.
func generateSSHPair(name, comment string) (sshPair, error) {
	fail := errors.New("could not generate the SSH key")
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return sshPair{}, fail
	}
	defer clear(priv)
	block, err := ssh.MarshalPrivateKey(priv, comment)
	if err != nil {
		return sshPair{}, fail
	}
	defer clear(block.Bytes)
	enc := pem.EncodeToMemory(block)
	defer clear(enc)
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return sshPair{}, fail
	}
	// An empty comment leaves the line without a trailing space.
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
	if comment != "" {
		line += " " + comment
	}
	return sshPair{
		// The stored value has no trailing newline, like every value `set`
		// stores; exec --secret-file adds one when it writes the file.
		private:     secret.New(name, bytes.TrimSpace(enc)),
		public:      line,
		fingerprint: ssh.FingerprintSHA256(sshPub),
	}, nil
}

func newSSHKeygen(g *globals) *cobra.Command {
	var (
		lf      layerFlags
		comment string
		force   bool
		yes     bool
	)
	cmd := &cobra.Command{
		Use:   "ssh-keygen NAME [--global|--project] [--comment TEXT] [--force] [--yes]",
		Short: "Generate an SSH key pair inside the vault, never on disk (user-only)",
		Args:  nameArg,
		RunE: func(cmd *cobra.Command, args []string) error {
			name := args[0]
			pubName := name + sshPubSuffix
			if err := lf.validate(); err != nil {
				return err
			}
			for _, n := range []string{name, pubName} {
				if err := checkName(n); err != nil {
					return err
				}
				if err := checkStartupEnv(n); err != nil {
					return err
				}
			}
			// Spaces around the comment are dropped, so the public line and
			// the private key carry the same comment.
			comment = strings.TrimSpace(comment)
			if !cmd.Flags().Changed("comment") {
				comment = name + "@qbit-vault"
			}
			if err := checkSSHComment(comment); err != nil {
				return err
			}
			cwd, err := getwd()
			if err != nil {
				return err
			}
			// The layer, as for set: the flag, else global outside a
			// repository, else the question.
			var layer vault.Layer
			switch {
			case lf.explicit():
				if layer, err = lf.pick(cwd); err != nil {
					return err
				}
			default:
				switch proj, perr := vault.ProjectLayer(cwd); {
				case perr == nil:
					ask, err := g.backend()
					if err != nil {
						return promptFail(err, "pass --global or --project")
					}
					i, err := ask.Choose(g.loc().T("q.where_live", name), layerOptions(g.loc(), proj), 0)
					if err != nil {
						return promptFail(err, "pass --global or --project")
					}
					layer = vault.Global()
					if i == 1 {
						layer = proj
					}
				case errors.Is(perr, vault.ErrNoProject):
					layer = vault.Global()
				default:
					return mapErr(perr, "")
				}
			}

			s, err := g.openSession()
			if err != nil {
				return err
			}
			defer s.close()
			if err := pausedLayer(s.v, layer, name); err != nil {
				return err
			}
			g.pullBeforeCmd(cmd, s)

			// The refusal names the record that actually clashes (NAME or NAME_PUB).
			existsOf := func(clash string) error {
				return usageError{clash + " already exists in " + layerName(layer) + "; pass --force to replace it"}
			}
			// Settle every clash before generating anything; the vault checks
			// again under its lock.
			taken, aliasOf, err := sshNamesTaken(s, layer, name, pubName)
			if err != nil {
				return mapErr(err, name)
			}
			if aliasErr := aliasOfError(aliasOf); aliasErr != nil && force {
				return aliasErr
			}
			if len(taken) > 0 && !force {
				clash := pubName
				if slices.Contains(taken, name) {
					clash = name
				}
				return existsOf(clash)
			}
			if len(taken) > 0 && !yes {
				ask, err := g.backend()
				if err != nil {
					return orInstead(err, usageError{"confirmation required; pass --yes"})
				}
				loc := g.loc()
				q := loc.T("q.ssh_replace", name, whereText(loc, layer))
				if err := confirmChange(ask, q, usageError{"confirmation required; pass --yes"}); err != nil {
					return err
				}
			}

			pair, err := generateSSHPair(name, comment)
			if err != nil {
				return err
			}
			defer pair.private.Wipe()
			res, err := s.v.PutPairWithGrants(layer, [2]vault.NamedRecord{
				{Name: name, Record: vault.Record{Value: pair.private, Kind: "secret", Description: sshKeyDesc}},
				{Name: pubName, Record: vault.Record{Value: secret.New(pubName, []byte(pair.public)), Kind: "text", Description: "SSH public key of " + name}},
			}, force, newGrantsEditor())
			// The vault write is saved and only ending the old grants failed:
			// the new key is real, so it is still audited and pushed, and the
			// error says so. The old grants are inert (they are bound to the
			// replaced records' ids, and the new records have new ones).
			var grantsStep vault.GrantsStepError
			stepFailed := errors.As(err, &grantsStep)
			if err != nil && !stepFailed {
				var ex vault.ExistsError
				switch {
				case errors.As(err, &ex) && ex.Alias:
					return aliasClash(ex.Name, "")
				case errors.Is(err, vault.ErrExists):
					if errors.As(err, &ex) && (ex.Name == name || ex.Name == pubName) {
						return existsOf(ex.Name)
					}
					return existsOf(name)
				}
				return mapErr(err, name)
			}
			if !followsNamingConvention(name) {
				_, _ = fmt.Fprint(cmd.ErrOrStderr(), warnNaming)
			}
			g.noteGrantsReset(cmd.ErrOrStderr(), res.Reset)
			g.record(cmd.ErrOrStderr(), audit.Record{Event: audit.EventSSHKeygen, Names: []string{name, pubName}, Layer: auditLayer(layer), Detail: "ed25519 " + pair.fingerprint})
			remoteState := g.pushAfterCmd(cmd, s)
			if stepFailed {
				// No cause: it may name a path.
				return fmt.Errorf("stored SSH key %s (%s), but ending the permissions of the old key failed; they are inert and cannot apply to the new key", name, layerText(layer))
			}
			if g.JSON {
				return writeJSON(cmd.OutOrStdout(), sshKeygenBody{OK: true, Name: name, PublicName: pubName, Layer: layerName(layer), PublicKey: pair.public, Fingerprint: pair.fingerprint, Remote: remoteState})
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "stored SSH key %s (%s)\npublic key (%s):\n%s\n%s\n", name, layerText(layer), pubName, pair.public, sshPubHint)
			return err
		},
	}
	lf.bind(cmd)
	cmd.Flags().StringVar(&comment, "comment", "", "comment of the key (default NAME@qbit-vault)")
	cmd.Flags().BoolVar(&force, "force", false, "replace an existing key pair (asks first)")
	cmd.Flags().BoolVar(&yes, "yes", false, "with --force, replace without asking (for scripts)")
	return cmd
}

// sshNamesTaken lists which of names are secrets of layer (taken) and which are
// aliases of another record (aliasOf: alias -> owner).
func sshNamesTaken(s *session, layer vault.Layer, names ...string) (taken []string, aliasOf map[string]string, err error) {
	all, err := s.v.ListAll()
	if err != nil {
		return nil, nil, err
	}
	defer wipeEntries(all)
	aliasOf = map[string]string{}
	for _, e := range all {
		if !sameLayer(e.Layer, layer) {
			continue
		}
		if slices.Contains(names, e.Name) {
			taken = append(taken, e.Name)
		}
		for _, a := range e.Record.Aliases {
			if slices.Contains(names, a) {
				aliasOf[a] = e.Name
				taken = append(taken, a)
			}
		}
	}
	return taken, aliasOf, nil
}

// aliasOfError is the refusal for --force over a name that is an alias: an
// alias is never replaced, the user removes it first.
func aliasOfError(aliasOf map[string]string) error {
	names := make([]string, 0, len(aliasOf))
	for a := range aliasOf {
		names = append(names, a)
	}
	if len(names) == 0 {
		return nil
	}
	slices.Sort(names)
	return aliasClash(names[0], aliasOf[names[0]])
}

func aliasClash(alias, owner string) error {
	if owner == "" {
		return usageError{alias + " is an alias of another secret; run 'qbit-vault unalias " + alias + "' first"}
	}
	return usageError{alias + " is an alias of " + owner + "; run 'qbit-vault unalias " + alias + "' first"}
}
