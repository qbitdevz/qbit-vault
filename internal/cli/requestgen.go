package cli

import (
	"context"
	"errors"
	"io"

	"github.com/qbitdevz/qbit-vault/internal/audit"
	"github.com/qbitdevz/qbit-vault/internal/broker"
	"github.com/qbitdevz/qbit-vault/internal/grants"
	"github.com/qbitdevz/qbit-vault/internal/prompt"
	"github.com/qbitdevz/qbit-vault/internal/refusal"
	"github.com/qbitdevz/qbit-vault/internal/vault"
)

// secret_request with generate (odd/tasks/ssh-keys.md S10, CONTRACT.md §
// Generating an SSH key): the agent asks the vault to make an SSH key. One
// dialog asks the user the layer (as for a new value) and the scope; on yes
// the pair is generated exactly like ssh-keygen (generateSSHPair, the same
// records) and stored in one locked write, and the grant the user chose is
// created. The answer carries the public key and its fingerprint; the private
// key never leaves the Secret that holds it.

const (
	hintPublicNameTaken = "The public key name of this key is already used. Ask for a different name, or ask the user to rename or remove NAME_PUB."
	// auditByAgent is the `by` of the records a request of the agent writes.
	auditByAgent = "agent"
)

// publicNameTaken is the refusal of a generation whose NAME_PUB is already a
// record or an alias that cwd resolves. A name that is stored is not refused
// here: the request is then a grant-only request for it.
func publicNameTaken(pubName string) refusal.Refusal {
	return refusal.New(refusal.Internal, pubName).
		WithMessage(pubName + " already exists; choose another name or ask the user to remove it").WithHint(hintPublicNameTaken)
}

// requestGenerate answers a `request` with generate for the name a that does
// not resolve. s is the caller's open session; the caller closes it.
func (g *globals) requestGenerate(e broker.Envelope, r broker.RequestRequest, s *session, a *asked, proj vault.Layer, inProject bool) (broker.RequestResponse, error) {
	loc := g.loc()
	name, pubName := a.f.Name, a.f.Name+sshPubSuffix
	if err := checkName(pubName); err != nil {
		return broker.RequestResponse{}, refusal.New(refusal.InvalidName, "")
	}

	// NAME_PUB is checked before anything is asked, and again once this call
	// has the dialog turn; NAME is checked the second time too.
	check := func() error {
		rec, _, err := s.v.Resolve(pubName, e.Cwd)
		switch {
		case err == nil:
			rec.Value.Wipe()
			return publicNameTaken(pubName)
		case !errors.Is(err, vault.ErrNotFound):
			return asRefusal(mapErr(err, pubName))
		}
		return nil
	}
	if err := check(); err != nil {
		return broker.RequestResponse{}, err
	}
	ask, err := g.backend()
	if err != nil {
		return broker.RequestResponse{}, refusal.New(refusal.Internal, "").WithMessage(msgNoPrompt)
	}
	release, err := g.takeDialogTurn()
	if err != nil {
		return broker.RequestResponse{}, err
	}
	defer release()
	if err := check(); err != nil {
		return broker.RequestResponse{}, err
	}
	if rec, _, err := s.v.Resolve(name, e.Cwd); err == nil {
		rec.Value.Wipe()
		return broker.RequestResponse{}, refusal.New(refusal.Internal, "").
			WithMessage(name + " changed while it was being asked; ask again").WithRetryable(true)
	}
	if g.callGone() {
		return broker.RequestResponse{}, errCallCancelled()
	}

	declined := func(outcome string) error {
		g.coolDownIn(s, name, a.layers)
		g.record(io.Discard, audit.Record{Event: audit.EventPrompt, Names: []string{name}, Outcome: outcome})
		return refusal.New(refusal.UserDeclined, name)
	}
	fail := func(err error) error {
		switch {
		case g.callGone():
			return errCallCancelled()
		case gaveUp(err):
			return declined("cancelled")
		case errors.Is(err, prompt.ErrUnavailable):
			return refusal.New(refusal.Internal, "").WithMessage(msgNoPrompt)
		}
		return asRefusal(err)
	}

	// The layer, asked as for a new value.
	layer := vault.Global()
	if inProject {
		def := 0
		if r.SuggestedLayer == "project" {
			def = 1
		}
		i, err := ask.Choose(loc.T("q.where_saved", name), layerOptions(loc, proj), def)
		if err != nil {
			return broker.RequestResponse{}, fail(err)
		}
		if i == 1 {
			layer = proj
		}
	}

	// The scope: those the record allows, as for a capture. A new key has no
	// binaries allowlist, so all_projects is never offered here.
	scopes := agentScopes(g.allowedScopes(name, layer, false, scopeOrder))
	if len(scopes) == 0 {
		return broker.RequestResponse{}, refusal.New(refusal.ScopeNotAllowed, name)
	}
	scopes = withAllProjects(scopes, g.allProjectsOffered(s.v, e.Cwd, name, layer, false, nil))
	opts, def := scopeLabels(loc, scopes, grants.ScopeOnce, true)
	who := prompt.RequesterIn(loc, hostOf(e.Session), "")
	where := whereText(loc, layer)
	question := loc.T("q.ssh_generate", who, name, where, prompt.Escape(r.Reason))
	grid := prompt.Grid{Rows: []prompt.Row{
		{Label: loc.T("row.who"), Value: who},
		{Label: loc.T("row.ssh_key"), Value: name, Mark: prompt.MarkKey},
		{Label: loc.T("row.why"), Value: prompt.Escape(r.Reason)},
		savedInRow(loc, where, !layer.Project),
	}, Tail: loc.T("q.ssh_generate_tail")}
	i, err := prompt.ChooseGrid(ask, question, grid, append(opts, denyOption(loc)), def)
	if err != nil {
		return broker.RequestResponse{}, fail(err)
	}
	if g.callGone() {
		// The client cancelled as the user answered: nothing is stored or granted.
		return broker.RequestResponse{}, errCallCancelled()
	}
	if i >= len(scopes) {
		return broker.RequestResponse{}, declined("denied")
	}
	scope := scopes[i]

	// Generate and store, in one locked write that never replaces.
	pair, err := generateSSHPair(name, name+"@qbit-vault")
	if err != nil {
		return broker.RequestResponse{}, refusal.New(refusal.Internal, "")
	}
	defer pair.private.Wipe()
	if _, err := s.v.PutPairWithGrants(layer, pair.records(name, pubName), false, newGrantsEditor()); err != nil {
		var exists vault.ExistsError
		if errors.As(err, &exists) {
			// A set stored a name while the user was answering: it wins.
			return broker.RequestResponse{}, refusal.New(refusal.Internal, "").
				WithMessage(exists.Name + " changed while it was being asked; ask again").WithRetryable(true)
		}
		return broker.RequestResponse{}, asRefusal(mapErr(err, name))
	}
	g.record(io.Discard, audit.Record{Event: audit.EventSSHKeygen, Names: []string{name, pubName}, Layer: auditLayer(layer),
		By: auditByAgent, Reason: r.Reason, Detail: "ed25519 " + pair.fingerprint})

	rec, _, err := s.v.Resolve(name, e.Cwd)
	if err != nil {
		return broker.RequestResponse{}, asRefusal(mapErr(err, name))
	}
	rec.Value.Wipe()
	cmd := quiet()
	req := g.grantRequest(rec.Name, layer, rec.ID, scope, 0, rec.Sensitive)
	hash, err := g.promptToken(cmd, s, req)
	if err != nil {
		return broker.RequestResponse{}, asRefusal(err)
	}
	gr, err := g.createVia(cmd, s, req, hash, "")
	if err != nil {
		return broker.RequestResponse{}, asRefusal(err)
	}
	g.record(io.Discard, audit.Record{Event: audit.EventPrompt, Names: []string{name}, Scope: string(scope), Outcome: "issued"})
	g.pushAfter(context.Background(), stderrOf(g), s)

	ref := broker.Ref{Name: name, Ref: "secret://" + name, Layer: layerName(layer)}
	out := broker.RequestResponse{OK: true, Refs: []broker.Ref{ref},
		Grant:     broker.GrantInfo{Scope: string(gr.Scope), ExpiresAt: expiryText(gr.ExpiresAt)},
		PublicKey: pair.public, Fingerprint: pair.fingerprint}
	if r.Single {
		out.Ref, out.Layer = ref.Ref, ref.Layer
	}
	return out, nil
}
