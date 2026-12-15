package cli

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/crypto/ssh"

	"github.com/qbitdevz/qbit-vault/internal/audit"
	"github.com/qbitdevz/qbit-vault/internal/prompt"
	"github.com/qbitdevz/qbit-vault/internal/secret"
	"github.com/qbitdevz/qbit-vault/internal/vault"
)

// ssh-import (odd/tasks/ssh-keys.md S2): a private key file of the user's is
// stored in the vault as NAME (re-encoded in the OpenSSH format without a
// passphrase; the vault encrypts it) and NAME_PUB. The key text lives in byte
// slices that are wiped when the command ends; no output, error or audit
// carries it, and errors name PATH and NAME only.

const (
	// sshImportMax bounds the file read: the largest RSA key is about 13 KiB.
	sshImportMax = 256 << 10
	// sshPassTries is how many passphrases are tried before refusing.
	sshPassTries  = 3
	msgWrongPass  = "wrong passphrase"
	sshMinRSABits = 2048
	msgReencode   = "could not re-encode the SSH key"
	// detailSourceRemoved is the detail of the audit record that says the
	// original file was wiped and removed (after the import's own record).
	detailSourceRemoved = "source removed"
)

type sshImportBody struct {
	OK            bool   `json:"ok"`
	Name          string `json:"name"`
	PublicName    string `json:"public_name"`
	Layer         string `json:"layer"`
	PublicKey     string `json:"public_key"`
	Fingerprint   string `json:"fingerprint"`
	SourceRemoved bool   `json:"source_removed"`
	// Remote is "synced" or "pending" when the vault syncs.
	Remote string `json:"remote,omitempty"`
}

// sshSource is a key file read and classified. data and key hold key
// material: wipe them.
type sshSource struct {
	path      string // as the user typed it, on one line
	data      []byte
	key       any // the parsed key, nil while it waits for a passphrase
	encrypted bool
	id        fileID // the file as it was read, for the wipe
}

// fileID is what ssh-import saw of the original file: which file it was
// (device and inode, through os.SameFile), its size and time, and a hash of the
// bytes read. The wipe happens after the dialogs, possibly minutes later; it
// only touches the path if that is still this file with these bytes.
type fileID struct {
	fi    os.FileInfo
	size  int64
	mtime time.Time
	sum   [sha256.Size]byte
}

// newFileID is the identity of the open file fi whose whole content is data.
func newFileID(fi os.FileInfo, data []byte) fileID {
	return fileID{fi: fi, size: fi.Size(), mtime: fi.ModTime(), sum: sha256.Sum256(data)}
}

// legacyPEM reports whether the source is a legacy encrypted PEM (a
// Proc-Type header), as opposed to the OpenSSH format.
func (s *sshSource) legacyPEM() bool {
	block, _ := pem.Decode(s.data)
	if block == nil {
		return false
	}
	defer clear(block.Bytes)
	return block.Type != "OPENSSH PRIVATE KEY"
}

func (s *sshSource) wipe() {
	clear(s.data)
	if s.key != nil {
		wipeRawKey(s.key)
	}
}

// openSource opens the file to import; tests replace it to swap the file
// between the look and the open.
var openSource = openNoBlock

func notAKey(path string) error { return usageError{path + " is not an SSH private key"} }

// readSSHSource reads the file and tells what it is without asking anything:
// a key that needs a passphrase is only marked, and refused up front when its
// public half already shows a key the vault will not take.
func readSSHSource(file string) (*sshSource, error) {
	path := oneLine(file)
	// Look before opening: opening a FIFO with no writer, or some devices,
	// blocks for ever. A link to a regular file is followed, as always.
	pre, err := os.Stat(file)
	if err != nil {
		return nil, usageError{"cannot read " + path}
	}
	if !pre.Mode().IsRegular() {
		return nil, usageError{path + " is not a regular file"}
	}
	// The open does not wait either, in case a FIFO took the path after the look.
	f, err := openSource(file)
	if err != nil {
		return nil, usageError{"cannot read " + path}
	}
	defer f.Close()
	// The handle that is read is the one that is described: the identity of
	// the file is taken from it, not from a second look at the path, and it
	// must be the file that was looked at.
	fi, err := f.Stat()
	if err != nil {
		return nil, usageError{"cannot read " + path}
	}
	if !fi.Mode().IsRegular() {
		return nil, usageError{path + " is not a regular file"}
	}
	if !os.SameFile(pre, fi) {
		return nil, usageError{"cannot read " + path}
	}
	data, err := io.ReadAll(io.LimitReader(f, sshImportMax+1))
	if err != nil {
		clear(data)
		return nil, usageError{"cannot read " + path}
	}
	src := &sshSource{path: path, data: data, id: newFileID(fi, data)}
	if len(data) > sshImportMax {
		src.wipe()
		return nil, notAKey(path)
	}
	// `openssl ecparam -genkey` writes an EC PARAMETERS block (public curve
	// parameters) before the key: skip it and read the next block. The key block
	// is then all the source holds; the original bytes are wiped.
	block, rest := pem.Decode(data)
	skipped := false
	for block != nil && block.Type == "EC PARAMETERS" {
		skipped = true
		block, rest = pem.Decode(rest)
	}
	if block == nil {
		src.wipe()
		return nil, notAKey(path)
	}
	if skipped {
		keyOnly := pem.EncodeToMemory(block)
		clear(data)
		src.data, data = keyOnly, keyOnly
	}
	clear(block.Bytes)
	if block.Type == "ENCRYPTED PRIVATE KEY" {
		src.wipe()
		return nil, usageError{path + " is a PKCS#8 key protected by a passphrase, which qbit-vault cannot open; convert it first with ssh-keygen -p -f " + path}
	}
	key, err := ssh.ParseRawPrivateKey(data)
	var missing *ssh.PassphraseMissingError
	switch {
	case errors.As(err, &missing):
		src.encrypted = true
		// An OpenSSH key shows its public half: refuse a weak or unsupported
		// key before asking for the passphrase.
		if missing.PublicKey != nil {
			if err := checkSSHKeyType(path, missing.PublicKey); err != nil {
				src.wipe()
				return nil, err
			}
		}
	case err != nil:
		// An EC key with the curve written as a full domain (macOS ssh-keygen
		// -m PKCS8) is refused by the standard parser: read it here.
		ec, derr := parseECWithDomain(data)
		if derr != nil {
			src.wipe()
			return nil, notAKey(path)
		}
		src.key = ec
	default:
		src.key = key
	}
	return src, nil
}

// checkSSHKeyType refuses what the vault will not store: RSA under 2048 bits
// and any key that is not Ed25519, RSA or ECDSA.
func checkSSHKeyType(path string, pub ssh.PublicKey) error {
	switch t := pub.Type(); {
	case t == ssh.KeyAlgoRSA:
		if rsaBits(pub) < sshMinRSABits {
			return usageError{path + " holds an RSA key under 2048 bits; generate a new one with qbit-vault ssh-keygen"}
		}
	case t == ssh.KeyAlgoED25519, strings.HasPrefix(t, "ecdsa-sha2-"):
	default:
		return usageError{path + " holds an unsupported key type; use Ed25519, RSA (2048 bits or more) or ECDSA"}
	}
	return nil
}

// openWithPassphrase asks the passphrase of an encrypted key, three tries,
// and parses the key with it.
func (g *globals) openWithPassphrase(src *sshSource) error {
	ask, err := g.backend()
	if err != nil {
		return promptFail(err, "")
	}
	req := prompt.SSHKeyPassphrase(src.path)
	for try := 0; try < sshPassTries; try++ {
		if try > 0 {
			req.Reason = g.loc().T("pass.sshkey.retry")
		}
		pass, err := ask.Passphrase(req)
		if err != nil {
			return promptFail(err, "")
		}
		if pass.Len() == 0 {
			pass.Wipe()
			continue
		}
		pb := pass.Reveal()
		key, perr := ssh.ParseRawPrivateKeyWithPassphrase(src.data, pb)
		clear(pb)
		pass.Wipe()
		if perr == nil {
			src.key = key
			return nil
		}
		// A wrong passphrase is x509.IncorrectPasswordError (for an OpenSSH
		// key, the check bytes differ). A legacy PEM (Proc-Type: ENCRYPTED)
		// decrypted with a wrong passphrase has valid padding once in about
		// 256 tries and then fails to parse with another error, so there any
		// failure is a wrong try. For an OpenSSH key every other failure is the
		// key's own (an option it cannot read, an unknown cipher): asking again
		// cannot fix it.
		if !errors.Is(perr, x509.IncorrectPasswordError) && !src.legacyPEM() {
			return usageError{src.path + " holds an unsupported or damaged key"}
		}
	}
	return usageError{msgWrongPass}
}

func newSSHImport(g *globals) *cobra.Command {
	var (
		lf      layerFlags
		file    string
		comment string
		force   bool
		yes     bool
	)
	cmd := &cobra.Command{
		Use:   "ssh-import NAME --file PATH [--global|--project] [--comment TEXT] [--force] [--yes]",
		Short: "Import an SSH private key file into the vault (user-only)",
		Long: `Import an SSH private key file into the vault (user-only).

Reads an OpenSSH, PKCS#1 or PKCS#8 private key (Ed25519, RSA of 2048 bits or
more, ECDSA). A key protected by a passphrase is opened with the passphrase
asked in a dialog (three tries). The vault stores NAME = the private key in the
OpenSSH format without a passphrase (the vault encrypts it) and NAME_PUB = its
public key line. Then a dialog offers to remove the original file: yes
overwrites it with zeros and deletes it; --yes answers yes.`,
		Args: nameArg,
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
			if file == "" {
				return usageError{"missing --file PATH"}
			}
			comment = strings.TrimSpace(comment)
			if !cmd.Flags().Changed("comment") {
				comment = name + "@qbit-vault"
			}
			if err := checkSSHComment(comment); err != nil {
				return err
			}
			// Read and classify the file before any question.
			src, err := readSSHSource(file)
			if err != nil {
				return err
			}
			defer src.wipe()
			cwd, err := getwd()
			if err != nil {
				return err
			}
			layer, err := g.sshLayer(lf, name, cwd)
			if err != nil {
				return err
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
			replacing, err := sshCheckClash(s, layer, name, pubName, force)
			if err != nil {
				return err
			}
			if src.encrypted {
				if err := g.openWithPassphrase(src); err != nil {
					return err
				}
			}
			signer, err := ssh.NewSignerFromKey(src.key)
			if err != nil {
				return usageError{src.path + " holds an unsupported key type; use Ed25519, RSA (2048 bits or more) or ECDSA"}
			}
			if err := checkSSHKeyType(src.path, signer.PublicKey()); err != nil {
				return err
			}
			if replacing {
				if err := g.sshConfirmReplace(name, layer, yes); err != nil {
					return err
				}
			}

			priv, err := encodeSSHKey(name, src.key, signer.PublicKey(), comment)
			if err != nil {
				return err
			}
			defer priv.Wipe()
			typ, fp := sshTypeText(signer.PublicKey()), ssh.FingerprintSHA256(signer.PublicKey())
			pubLine := sshPublicLine(signer.PublicKey(), comment)
			res, stepFailed, err := sshStore(s, layer, name, pubName, [2]vault.NamedRecord{
				{Name: name, Record: vault.Record{Value: priv, Kind: "secret", Description: "SSH private key (" + typ + ")"}},
				{Name: pubName, Record: vault.Record{Value: secret.New(pubName, []byte(pubLine)), Kind: "text", Description: "SSH public key of " + name}},
			}, force)
			if err != nil {
				return err
			}
			stderr := cmd.ErrOrStderr()
			if !followsNamingConvention(name) {
				_, _ = fmt.Fprint(stderr, warnNaming)
			}
			g.noteGrantsReset(stderr, res.Reset)
			g.record(stderr, audit.Record{Event: audit.EventSSHImport, Names: []string{name, pubName}, Layer: auditLayer(layer), Detail: typ + " " + fp})
			remoteState := g.pushAfterCmd(cmd, s)
			if stepFailed {
				// No cause: it may name a path.
				return fmt.Errorf("imported SSH key %s (%s), but ending the permissions of the old key failed; they are inert and cannot apply to the new key", name, layerText(layer))
			}
			// The key is in the vault (and pushed): now the original.
			removed := g.offerRemoval(stderr, file, src, yes)
			if removed {
				g.record(stderr, audit.Record{Event: audit.EventSSHImport, Names: []string{name, pubName}, Layer: auditLayer(layer), Detail: detailSourceRemoved})
			}
			if g.JSON {
				return writeJSON(cmd.OutOrStdout(), sshImportBody{OK: true, Name: name, PublicName: pubName, Layer: layerName(layer), PublicKey: pubLine, Fingerprint: fp, SourceRemoved: removed, Remote: remoteState})
			}
			out := fmt.Sprintf("imported SSH key %s (%s)\npublic key (%s):\n%s\nfingerprint: %s\n", name, layerText(layer), pubName, pubLine, fp)
			if removed {
				out += "removed the original file " + src.path + "\n"
			}
			_, err = io.WriteString(cmd.OutOrStdout(), out)
			return err
		},
	}
	lf.bind(cmd)
	cmd.Flags().StringVar(&file, "file", "", "the private key file to import")
	cmd.Flags().StringVar(&comment, "comment", "", "comment of the key (default NAME@qbit-vault)")
	cmd.Flags().BoolVar(&force, "force", false, "replace an existing key pair (asks first)")
	cmd.Flags().BoolVar(&yes, "yes", false, "answer yes to the replace and remove-the-original questions (for scripts)")
	return cmd
}

// encodeSSHKey re-encodes key in the OpenSSH format without a passphrase and
// checks that it reads back as the same key. The intermediate buffers are
// wiped; the result is a Secret.
func encodeSSHKey(name string, key any, pub ssh.PublicKey, comment string) (secret.Secret, error) {
	fail := errors.New(msgReencode)
	block, err := ssh.MarshalPrivateKey(key, comment)
	if err != nil {
		return secret.Secret{}, fail
	}
	defer clear(block.Bytes)
	enc := bytes.TrimSpace(pem.EncodeToMemory(block))
	defer clear(enc)
	back, err := ssh.ParsePrivateKey(enc)
	if err != nil || !bytes.Equal(back.PublicKey().Marshal(), pub.Marshal()) {
		return secret.Secret{}, fail
	}
	return secret.New(name, enc), nil
}

// offerRemoval asks whether to remove the original file and does it when the
// answer is yes. It reports whether the file is gone. A no, a cancel and a
// missing dialog leave it (the last with a note); a file that cannot be wiped
// (other hard links, a directory that does not let it go, or a path that no
// longer holds the file that was imported) is a warning: the key is already in
// the vault.
func (g *globals) offerRemoval(stderr io.Writer, file string, src *sshSource, yes bool) bool {
	if !yes {
		ask, err := g.backend()
		var ok bool
		if err == nil {
			ok, err = ask.Confirm(g.loc().T("q.ssh_remove_source", src.path))
		}
		switch {
		case errors.Is(err, prompt.ErrUnavailable):
			fmt.Fprintf(stderr, "note: %s was kept; pass --yes to remove it after importing\n", src.path)
			return false
		case err != nil || !ok:
			return false
		}
	}
	if err := wipeFile(file, src.id); err != nil {
		switch {
		case errors.Is(err, errHardLinked):
			fmt.Fprintf(stderr, "warning: %s has other hard links; it was not removed\n", src.path)
		case errors.Is(err, errChanged):
			fmt.Fprintf(stderr, "warning: %s changed since it was read; it was not removed\n", src.path)
		default:
			fmt.Fprintf(stderr, "warning: %s was not removed: %s\n", src.path, err)
		}
		return false
	}
	return true
}

// errNotRegular is the reason wipeFile refuses a directory, a link, a device.
var errNotRegular = errors.New("it is not a regular file")

// errHardLinked is the reason wipeFile refuses a file with another name:
// zeroing it would zero the other names too.
var errHardLinked = errors.New("it has other hard links")

// errNoUnlink is the reason wipeFile refuses a file it could overwrite but not
// delete.
var errNoUnlink = errors.New("its directory is not writable")

// errChanged is the reason wipeFile refuses a path that no longer holds the
// file that was read: another file, or the same one with other content, size
// or time. Zeroing it would destroy something the import never saw.
var errChanged = errors.New("it changed since it was read")

// sameFile reports whether fi, a view of path, is still the file id describes.
func (id fileID) sameFile(fi os.FileInfo) bool {
	return id.fi != nil && os.SameFile(id.fi, fi) && fi.Size() == id.size && fi.ModTime().Equal(id.mtime)
}

// wipeFile overwrites the regular file at path with zeros, syncs it and
// removes it, but only if path still is the file id describes (same file, size
// and time, and the same bytes). It never follows or wipes anything that is
// not a regular file, that has another hard link, or that this user cannot
// delete: all of that is checked before a byte is written, so a refused file
// is left intact. Hard links are looked at again on the open handle, and the
// path is checked once more before the removal. The reasons carry no path and
// no content.
func wipeFile(path string, id fileID) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return errors.New("it cannot be read")
	}
	if !fi.Mode().IsRegular() {
		return errNotRegular
	}
	if !id.sameFile(fi) {
		return errChanged
	}
	if otherLinks(path, fi) {
		return errHardLinked
	}
	if !canUnlink(path, fi) {
		return errNoUnlink
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return errors.New("it cannot be overwritten")
	}
	closed := false
	defer func() {
		if !closed {
			_ = f.Close()
		}
	}()
	// The open file must be the one that was checked, and a name made for it
	// since the first look is seen now.
	fi2, err := f.Stat()
	if err != nil || !fi2.Mode().IsRegular() || !id.sameFile(fi2) {
		return errChanged
	}
	if otherLinks(path, fi2) {
		return errHardLinked
	}
	// The bytes are the ones that were imported (the file is at most
	// sshImportMax; a bigger one never got this far).
	data, err := io.ReadAll(io.LimitReader(f, id.size+1))
	same := err == nil && int64(len(data)) == id.size && sha256.Sum256(data) == id.sum
	clear(data)
	if err != nil {
		return errors.New("it cannot be read")
	}
	if !same {
		return errChanged
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return errors.New("it cannot be overwritten")
	}
	zeros := make([]byte, 64<<10)
	for left := id.size; left > 0; {
		n := int64(len(zeros))
		if left < n {
			n = left
		}
		if _, err := f.Write(zeros[:n]); err != nil {
			return errors.New("it cannot be overwritten")
		}
		left -= n
	}
	if err := f.Sync(); err != nil {
		return errors.New("it cannot be overwritten")
	}
	closed = true
	if err := f.Close(); err != nil {
		return errors.New("it cannot be overwritten")
	}
	// A last look: do not remove a different file that took the path while the
	// old one was being zeroed. (A swap between this check and the removal is
	// not closed: the removal is by path.)
	if fi3, err := os.Lstat(path); err != nil || !os.SameFile(id.fi, fi3) {
		return errChanged
	}
	if err := os.Remove(path); err != nil {
		return errors.New("it cannot be deleted")
	}
	return nil
}
