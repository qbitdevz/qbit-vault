package cli

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"encoding/pem"
	"errors"
	"math/big"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/qbitdevz/qbit-vault/internal/vault"
)

// Helpers shared by ssh-keygen, ssh-import, ssh-list and ssh-export
// (odd/tasks/ssh-keys.md): where a key lives, which names it clashes with, how
// it is stored, and how a stored private key is read. A private key never
// leaves these functions as text: callers hold it as bytes they wipe, and no
// error here carries key material.

// sshLayer is the layer of an SSH key command, as for set: the flag, else
// global outside a repository, else the layer question in a dialog.
func (g *globals) sshLayer(lf layerFlags, name, cwd string) (vault.Layer, error) {
	if lf.explicit() {
		return lf.pick(cwd)
	}
	proj, perr := vault.ProjectLayer(cwd)
	switch {
	case perr == nil:
		ask, err := g.backend()
		if err != nil {
			return vault.Layer{}, promptFail(err, "pass --global or --project")
		}
		i, err := ask.Choose(g.loc().T("q.where_live", name), layerOptions(g.loc(), proj), 0)
		if err != nil {
			return vault.Layer{}, promptFail(err, "pass --global or --project")
		}
		if i == 1 {
			return proj, nil
		}
		return vault.Global(), nil
	case errors.Is(perr, vault.ErrNoProject):
		return vault.Global(), nil
	}
	return vault.Layer{}, mapErr(perr, "")
}

// sshCheckClash settles every clash of NAME and NAME_PUB in layer before
// anything is generated or read: it returns whether something would be
// replaced, or the refusal. The vault checks again under its lock.
func sshCheckClash(s *session, layer vault.Layer, name, pubName string, force bool) (replacing bool, err error) {
	taken, aliasOf, err := sshNamesTaken(s, layer, name, pubName)
	if err != nil {
		return false, mapErr(err, name)
	}
	if aliasErr := aliasOfError(aliasOf); aliasErr != nil && force {
		return false, aliasErr
	}
	if len(taken) > 0 && !force {
		clash := pubName
		if slices.Contains(taken, name) {
			clash = name
		}
		return false, sshExists(layer, clash)
	}
	return len(taken) > 0, nil
}

// sshExists is the refusal that names the record that clashes.
func sshExists(layer vault.Layer, clash string) error {
	return usageError{clash + " already exists in " + layerName(layer) + "; pass --force to replace it"}
}

// sshConfirmReplace asks the --force replace question unless yes: no prompt
// backend is `confirmation required; pass --yes`, a no or a cancel is
// cancelled.
func (g *globals) sshConfirmReplace(name string, layer vault.Layer, yes bool) error {
	if yes {
		return nil
	}
	ask, err := g.backend()
	if err != nil {
		return orInstead(err, usageError{msgConfirmNeeded})
	}
	loc := g.loc()
	return confirmChange(ask, loc.T("q.ssh_replace", name, whereText(loc, layer)), usageError{msgConfirmNeeded})
}

// sshStore writes the pair in one locked write. stepFailed reports that the
// pair is stored and only ending the old grants failed (err is nil then).
func sshStore(s *session, layer vault.Layer, name, pubName string, recs [2]vault.NamedRecord, force bool) (res vault.GrantsResult, stepFailed bool, err error) {
	// A replace keeps the old description, except that the one this tool gave
	// (`SSH private key (<type>)`, or none on a key stored by set) follows the
	// new type; a description the user wrote stays, and so does the description
	// of a record that is not an SSH key.
	redescribe := vault.RedescribeReplaced(func(n string, old vault.Record) (string, bool) {
		if n != name {
			return "", false
		}
		// Only an SSH key whose description is none or exactly the one this
		// tool gave it follows the new type: a description the user wrote
		// (even "SSH private key (prod deploy)"), and any record that is not an
		// SSH key, keep theirs.
		if (old.Description == "" || sshAutoDescription(old.Description)) && isSSHKeyRecord(old) {
			return recs[0].Record.Description, true
		}
		return "", false
	})
	res, err = s.v.PutPairWithGrants(layer, recs, force, newGrantsEditor(), redescribe)
	var grantsStep vault.GrantsStepError
	if errors.As(err, &grantsStep) {
		return res, true, nil
	}
	if err == nil {
		return res, false, nil
	}
	var ex vault.ExistsError
	switch {
	case errors.As(err, &ex) && ex.Alias:
		return res, false, aliasClash(ex.Name, "")
	case errors.Is(err, vault.ErrExists):
		if errors.As(err, &ex) && (ex.Name == name || ex.Name == pubName) {
			return res, false, sshExists(layer, ex.Name)
		}
		return res, false, sshExists(layer, name)
	}
	return res, false, mapErr(err, name)
}

// sshAutoDescriptionRE is the description ssh-keygen and ssh-import give a
// private key: `SSH private key (<type>)` with a type sshTypeText produces.
var sshAutoDescriptionRE = regexp.MustCompile(`^SSH private key \((ed25519|rsa-[0-9]+|ecdsa-nistp(256|384|521))\)$`)

// sshAutoDescription reports whether d is exactly a description this tool gave
// a private key, so that a description the user wrote is never taken for one.
func sshAutoDescription(d string) bool { return sshAutoDescriptionRE.MatchString(d) }

// sshTypeText is the short type of a public key, as the description and the
// audit say it: ed25519, rsa-3072, ecdsa-nistp256.
func sshTypeText(pub ssh.PublicKey) string {
	switch t := pub.Type(); {
	case t == ssh.KeyAlgoED25519:
		return "ed25519"
	case t == ssh.KeyAlgoRSA:
		if bits := rsaBits(pub); bits > 0 {
			return "rsa-" + strconv.Itoa(bits)
		}
		return "rsa"
	case strings.HasPrefix(t, "ecdsa-sha2-"):
		return "ecdsa-" + strings.TrimPrefix(t, "ecdsa-sha2-")
	default:
		return t
	}
}

// rsaBits is the modulus size of an RSA public key, 0 when it is not one.
func rsaBits(pub ssh.PublicKey) int {
	if c, ok := pub.(ssh.CryptoPublicKey); ok {
		if k, ok := c.CryptoPublicKey().(*rsa.PublicKey); ok {
			return k.N.BitLen()
		}
	}
	return 0
}

// sshPublicLine is the authorized_keys line of pub, with the comment when it
// is not empty (no trailing space otherwise).
func sshPublicLine(pub ssh.PublicKey, comment string) string {
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	if comment != "" {
		line += " " + comment
	}
	return line
}

// sshKeyInfo is what the vault shows of a stored private key: never the key.
type sshKeyInfo struct {
	pub         ssh.PublicKey
	typ         string
	fingerprint string
	comment     string
}

// parseSSHKey reads a private key stored without a passphrase. ok is false
// when value is not one (a passphrase-protected key included: the vault never
// stores one). The returned raw key must be wiped with wipeRawKey.
func parseSSHKey(value []byte) (info sshKeyInfo, raw any, ok bool) {
	raw, err := ssh.ParseRawPrivateKey(value)
	if err != nil {
		return sshKeyInfo{}, nil, false
	}
	signer, err := ssh.NewSignerFromKey(raw)
	if err != nil {
		wipeRawKey(raw)
		return sshKeyInfo{}, nil, false
	}
	pub := signer.PublicKey()
	return sshKeyInfo{pub: pub, typ: sshTypeText(pub), fingerprint: ssh.FingerprintSHA256(pub), comment: opensshComment(value)}, raw, true
}

// isSSHKeyRecord reports whether the value of rec parses as an SSH private
// key (what makes a record an SSH key). The value is only parsed in memory and
// wiped at once.
func isSSHKeyRecord(rec vault.Record) bool {
	value := rec.Value.Reveal()
	defer clear(value)
	_, raw, ok := parseSSHKey(value)
	if ok {
		wipeRawKey(raw)
	}
	return ok
}

// isOwnPublicRecord is the test that a record is the public key ssh-keygen made
// for the key name: it has the description `SSH public key of NAME`. The remove
// paths use it twice, when they decide and again under the vault lock.
func isOwnPublicRecord(name string) func(vault.Record) bool {
	return func(r vault.Record) bool { return r.Description == sshPublicDesc(name) }
}

// sshPairNames looks, in layer, for the public key of the SSH key name:
// pubName is its name (NAME_PUB), own says that the layer holds it with the
// description ssh-keygen gave it, so it is removed with the key, and foreign
// that the layer holds a record of that name that is not the key's own, which
// stays.
func sshPairNames(s *session, layer vault.Layer, name string) (pubName string, own, foreign bool, err error) {
	pubName = name + sshPubSuffix
	all, err := s.v.ListAll()
	if err != nil {
		return "", false, false, err
	}
	defer wipeEntries(all)
	for _, o := range all {
		if o.Name == pubName && sameLayer(o.Layer, layer) {
			own = isOwnPublicRecord(name)(o.Record)
			foreign = !own
		}
	}
	return pubName, own, foreign, nil
}

// wipeRawKey zeroes what it can of a parsed private key. The standard library
// keeps some RSA precomputed values to itself, so this is best effort; the
// Ed25519 seed and every big integer it exposes are cleared.
func wipeRawKey(key any) {
	switch k := key.(type) {
	case *ed25519.PrivateKey:
		clear(*k)
	case ed25519.PrivateKey:
		clear(k)
	case *ecdsa.PrivateKey:
		wipeInt(k.D)
	case *rsa.PrivateKey:
		wipeInt(k.D)
		for _, p := range k.Primes {
			wipeInt(p)
		}
		wipeInt(k.Precomputed.Dp)
		wipeInt(k.Precomputed.Dq)
		wipeInt(k.Precomputed.Qinv)
	}
}

func wipeInt(n *big.Int) {
	if n != nil {
		clear(n.Bits())
	}
}

// opensshComment reads the comment of an OpenSSH private key stored without a
// passphrase; "" for any other format or when it has none. x/crypto does not
// expose it, so the private section is read here with its own wire types.
func opensshComment(value []byte) string {
	block, _ := pem.Decode(value)
	if block == nil || block.Type != "OPENSSH PRIVATE KEY" {
		return ""
	}
	defer clear(block.Bytes)
	const magic = "openssh-key-v1\x00"
	if !bytes.HasPrefix(block.Bytes, []byte(magic)) {
		return ""
	}
	var outer struct {
		CipherName string
		KdfName    string
		KdfOpts    string
		NumKeys    uint32
		PubKey     []byte
		PrivBlock  []byte
	}
	if ssh.Unmarshal(block.Bytes[len(magic):], &outer) != nil || outer.NumKeys != 1 || outer.CipherName != "none" {
		return ""
	}
	defer clear(outer.PrivBlock)
	var inner struct {
		Check1  uint32
		Check2  uint32
		Keytype string
		Rest    []byte `ssh:"rest"`
	}
	if ssh.Unmarshal(outer.PrivBlock, &inner) != nil || inner.Check1 != inner.Check2 {
		return ""
	}
	defer clear(inner.Rest)
	switch kt := inner.Keytype; {
	case kt == ssh.KeyAlgoED25519:
		var k struct {
			Pub     []byte
			Priv    []byte
			Comment string
			Pad     []byte `ssh:"rest"`
		}
		defer func() { clear(k.Priv) }()
		if ssh.Unmarshal(inner.Rest, &k) != nil {
			return ""
		}
		return k.Comment
	case kt == ssh.KeyAlgoRSA:
		var k struct {
			N, E, D, Iqmp, P, Q *big.Int
			Comment             string
			Pad                 []byte `ssh:"rest"`
		}
		defer func() { wipeInt(k.D); wipeInt(k.Iqmp); wipeInt(k.P); wipeInt(k.Q) }()
		if ssh.Unmarshal(inner.Rest, &k) != nil {
			return ""
		}
		return k.Comment
	case strings.HasPrefix(kt, "ecdsa-sha2-"):
		var k struct {
			Curve   string
			Pub     []byte
			D       *big.Int
			Comment string
			Pad     []byte `ssh:"rest"`
		}
		defer func() { wipeInt(k.D) }()
		if ssh.Unmarshal(inner.Rest, &k) != nil {
			return ""
		}
		return k.Comment
	}
	return ""
}
