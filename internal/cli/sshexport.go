package cli

import (
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"
	"golang.org/x/crypto/ssh"

	"github.com/qbitdevz/qbit-vault/internal/audit"
	"github.com/qbitdevz/qbit-vault/internal/exportfile"
	"github.com/qbitdevz/qbit-vault/internal/prompt"
	"github.com/qbitdevz/qbit-vault/internal/vault"
)

// ssh-export (odd/tasks/ssh-keys.md S4): the public line of a stored key, or
// its private key written encrypted under a passphrase chosen now. No plain
// private key ever leaves the vault: --private has no stdout form and always
// encrypts; the key and the passphrase live in byte slices that are wiped.

const (
	msgExportStdout = "an exported private key is never written to stdout; use --out PATH"
	msgExportEmpty  = "an exported private key must be encrypted; type a passphrase"
)

type sshExportBody struct {
	OK          bool   `json:"ok"`
	Name        string `json:"name"`
	Layer       string `json:"layer"`
	Kind        string `json:"kind"` // "public" or "private"
	Fingerprint string `json:"fingerprint"`
	PublicKey   string `json:"public_key,omitempty"`
	File        string `json:"file,omitempty"`
}

func newSSHExport(g *globals) *cobra.Command {
	var (
		public, private, force bool
		out                    string
	)
	cmd := &cobra.Command{
		Use:   "ssh-export NAME (--public [--out PATH] | --private --out PATH [--force])",
		Short: "Export the public line of an SSH key, or its private key encrypted (user-only)",
		Long: `Export an SSH key stored in the vault (user-only).

--public prints the public key line, or writes it (mode 0644) with --out PATH.

--private writes the private key to PATH, always encrypted: the passphrase is
asked twice in a dialog (an empty one is refused), and the key is written in
the OpenSSH format encrypted with it (ssh -i and ssh-import read it), atomically,
mode 0600, after a confirmation dialog. An existing PATH is refused unless
--force; the private key is never written to stdout.`,
		Args: nameArg,
		RunE: func(cmd *cobra.Command, args []string) error {
			name := args[0]
			switch {
			case public && private:
				return usageError{"choose only one of --public and --private"}
			case !public && !private:
				return usageError{"pass --public or --private"}
			}
			if err := checkName(name); err != nil {
				return err
			}
			toFile := writesToFile(out)
			if private && !toFile {
				return usageError{msgExportStdout}
			}
			displayPath := oneLine(out)
			if toFile && !force && exportfile.Exists(out) {
				return usageError{displayPath + " exists; pass --force to overwrite"}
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
			g.pullBeforeCmd(cmd, s)
			e, err := findAsked(s, name, layerFlags{}, cwd)
			if err != nil {
				return err
			}
			defer e.Record.Value.Wipe()
			value := e.Record.Value.Reveal()
			defer clear(value)
			info, raw, ok := parseSSHKey(value)
			if !ok {
				return usageError{name + " is not an SSH private key"}
			}
			defer wipeRawKey(raw)

			if public {
				return g.exportPublic(cmd, e, info, out, force)
			}
			ask, err := g.backend()
			if err != nil {
				return promptFail(err, "")
			}
			pass, err := ask.Passphrase(prompt.ExportPassphrase.Twice())
			if err != nil {
				return promptFail(err, "")
			}
			defer pass.Wipe()
			if pass.Len() == 0 {
				return usageError{msgExportEmpty}
			}
			q := g.loc().T("q.ssh_export", e.Name, layerText(e.Layer), displayPath)
			if err := confirmChange(ask, q, usageError{msgConfirmNeeded}); err != nil {
				return err
			}
			pb := pass.Reveal()
			defer clear(pb)
			block, err := ssh.MarshalPrivateKeyWithPassphrase(raw, info.comment, pb)
			if err != nil {
				return errors.New("could not encrypt the SSH key")
			}
			defer clear(block.Bytes)
			data := pem.EncodeToMemory(block)
			defer clear(data)
			switch err := exportfile.Write(out, data, force); {
			case errors.Is(err, exportfile.ErrExists):
				return usageError{displayPath + " exists; pass --force to overwrite"}
			case err != nil:
				return usageError{"cannot write " + displayPath}
			}
			g.record(cmd.ErrOrStderr(), audit.Record{Event: audit.EventSSHExport, Names: []string{e.Name}, Layer: auditLayer(e.Layer), Detail: "private encrypted " + info.fingerprint})
			if g.JSON {
				return writeJSON(cmd.OutOrStdout(), sshExportBody{OK: true, Name: e.Name, Layer: layerName(e.Layer), Kind: "private", Fingerprint: info.fingerprint, File: out})
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "exported the private SSH key %s (%s) to %s, encrypted with the passphrase you typed\n", e.Name, layerText(e.Layer), displayPath)
			return err
		},
	}
	cmd.Flags().BoolVar(&public, "public", false, "export the public key line")
	cmd.Flags().BoolVar(&private, "private", false, "export the private key, encrypted with a passphrase (needs --out)")
	cmd.Flags().StringVar(&out, "out", "", "write to PATH instead of stdout (required for --private)")
	cmd.Flags().BoolVar(&force, "force", false, "replace PATH if it exists")
	return cmd
}

// writesToFile reports whether --out names a file: empty and "-" mean stdout.
func writesToFile(out string) bool { return out != "" && out != "-" }

// exportPublic prints or writes the public line of the key. A public line is
// not secret, so nothing is asked.
func (g *globals) exportPublic(cmd *cobra.Command, e vault.Entry, info sshKeyInfo, out string, force bool) error {
	line := sshPublicLine(info.pub, info.comment)
	toFile := writesToFile(out)
	if toFile {
		if err := writeFileAtomic(out, []byte(line+"\n"), 0o644, force); err != nil {
			if errors.Is(err, exportfile.ErrExists) {
				return usageError{oneLine(out) + " exists; pass --force to overwrite"}
			}
			return usageError{"cannot write " + oneLine(out)}
		}
	}
	g.record(cmd.ErrOrStderr(), audit.Record{Event: audit.EventSSHExport, Names: []string{e.Name}, Layer: auditLayer(e.Layer), Detail: "public"})
	switch {
	case g.JSON:
		body := sshExportBody{OK: true, Name: e.Name, Layer: layerName(e.Layer), Kind: "public", Fingerprint: info.fingerprint, PublicKey: line}
		if toFile {
			body.File = out
		}
		return writeJSON(cmd.OutOrStdout(), body)
	case toFile:
		_, err := fmt.Fprintf(cmd.OutOrStdout(), "wrote the public key of %s to %s\n", e.Name, oneLine(out))
		return err
	}
	_, err := io.WriteString(cmd.OutOrStdout(), line+"\n")
	return err
}

// writeFileAtomic writes data to path through a temp file of the same
// directory (created with O_EXCL, synced, mode set), then puts it in place with
// exportfile.Place: without force a file that is there at that moment, one made
// since the early check included, is exportfile.ErrExists and is never replaced.
// The temp file is removed on every failure.
func writeFileAtomic(path string, data []byte, mode os.FileMode, force bool) error {
	if !force && exportfile.Exists(path) {
		return exportfile.ErrExists // the early, cheap refusal; Place is the one that holds
	}
	var sfx [4]byte
	if _, err := rand.Read(sfx[:]); err != nil {
		return err
	}
	tmp := filepath.Join(filepath.Dir(path), fmt.Sprintf(".%s.tmp.%d.%x", filepath.Base(path), os.Getpid(), sfx))
	fh, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	fail := func(err error) error {
		_ = fh.Close()
		_ = os.Remove(tmp)
		return err
	}
	if _, err := fh.Write(data); err != nil {
		return fail(err)
	}
	if err := fh.Chmod(mode); err != nil && !errors.Is(err, errors.ErrUnsupported) {
		return fail(err)
	}
	if err := fh.Sync(); err != nil {
		return fail(err)
	}
	if err := fh.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return exportfile.Place(tmp, path, force)
}
