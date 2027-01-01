package cli

import (
	"cmp"
	"context"
	"errors"
	"io"
	"time"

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
	// Positions of the answers of the generate dialogs.
	layerAnswerProject  = 1 // the layer question: 0 is all projects, 1 this project
	hintPublicNameTaken = "The public key name of this key is already used. Ask for a different name, or ask the user to rename or remove NAME_PUB."
	// auditByAgent is the `by` of the records a request of the agent writes.
	auditByAgent = "agent"

	// noTTLOverride asks grantRequest for the default lifetime of the scope.
	noTTLOverride time.Duration = 0

	msgGenerateNotGranted = "the SSH key could not be granted, so it was not kept; ask again"
	// hintGenerateRolledBack is the fixed hint of that refusal.
	hintGenerateRolledBack = "Nothing was stored; call secret_request again."
	// The `detail` of the audit records of a failed grant (the cause, a
	// refusal type, follows after "; cause: "). The rollback is an ssh-rm
	// record by the agent; when it fails too the record is a warning.
	detailRolledBack     = "rollback of a generated key; the grant could not be created"
	detailRollbackFailed = "generated key stored but could not be granted or removed; run ssh-rm"
)

// publicNameTaken is the refusal of a generation whose NAME_PUB is already a
// record or an alias that cwd resolves. A name that is stored is not refused
// here: the request is then a grant-only request for it.
func publicNameTaken(pubName string) refusal.Refusal {
	return refusal.New(refusal.Internal, pubName).
		WithMessage(pubName + " already exists; choose another name or ask the user to remove it").WithHint(hintPublicNameTaken)
}

// requestGenerate answers a `request` with generate for the one name that does
// not resolve. s is the caller's open session; the caller closes it. Four
// steps: the checks and the dialog turn, the dialog, the one locked write of
// the pair, and the grant the user chose.
func (g *globals) requestGenerate(e broker.Envelope, r broker.RequestRequest, s *session, a *asked, proj vault.Layer, inProject bool) (broker.RequestResponse, error) {
	name, pubName := a.f.Name, a.f.Name+sshPubSuffix
	if err := checkName(pubName); err != nil {
		return broker.RequestResponse{}, refusal.New(refusal.InvalidName, "")
	}
	ask, release, err := g.generateGate(e, s, name, pubName)
	if err != nil {
		return broker.RequestResponse{}, err
	}
	defer release()

	layer, scope, err := g.generateDialog(ask, e, r, s, a, proj, inProject)
	if err != nil {
		return broker.RequestResponse{}, err
	}
	pair, err := g.generateStore(s, layer, name, pubName, r.Reason)
	if err != nil {
		return broker.RequestResponse{}, err
	}
	defer pair.private.Wipe()
	gr, err := g.generateGrant(e, s, layer, name, pubName, scope, r.Reason)
	if err != nil {
		return broker.RequestResponse{}, err
	}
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

// generateGate is the checks before anything is asked, then the backend and the
// dialog turn (the caller releases it). NAME_PUB is checked before the turn and
// again once it is held, and NAME once: a store made while this call waited
// wins and is the retryable `changed while it was being asked`.
func (g *globals) generateGate(e broker.Envelope, s *session, name, pubName string) (prompt.Backend, func(), error) {
	checkPub := func() error {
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
	if err := checkPub(); err != nil {
		return nil, nil, err
	}
	ask, err := g.backend()
	if err != nil {
		return nil, nil, refusal.New(refusal.Internal, "").WithMessage(msgNoPrompt)
	}
	release, err := g.takeDialogTurn()
	if err != nil {
		return nil, nil, err
	}
	if err := checkPub(); err != nil {
		release()
		return nil, nil, err
	}
	if rec, _, err := s.v.Resolve(name, e.Cwd); err == nil {
		rec.Value.Wipe()
		release()
		return nil, nil, refusal.New(refusal.Internal, "").
			WithMessage(name + " changed while it was being asked; ask again").WithRetryable(true)
	}
	if g.callGone() {
		release()
		return nil, nil, errCallCancelled()
	}
	return ask, release, nil
}

// generateDialog asks the layer (as for a new value, only in a repository) and
// then the permission, and returns what the user chose. A deny, a cancel and a
// timeout are a capture's: `user_declined` and the cooldown.
func (g *globals) generateDialog(ask prompt.Backend, e broker.Envelope, r broker.RequestRequest, s *session, a *asked, proj vault.Layer, inProject bool) (vault.Layer, grants.Scope, error) {
	loc := g.loc()
	name := a.f.Name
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

	layer := vault.Global()
	if inProject {
		def := 0 // suggested_layer only preselects
		if r.SuggestedLayer == "project" {
			def = layerAnswerProject
		}
		i, err := ask.Choose(loc.T("q.where_saved", name), layerOptions(loc, proj), def)
		if err != nil {
			return layer, "", fail(err)
		}
		if i == layerAnswerProject {
			layer = proj
		}
		// A layer that was paused while the user answered is refused as for any
		// new value, before the permission question.
		if err := pausedLayer(s.v, layer, name); err != nil {
			return layer, "", asRefusal(err)
		}
	}

	// The scopes the record allows, as for a capture; once is preselected and
	// suggested_scope is only a hint. A new key has no binaries allowlist, so
	// all_projects is never offered here.
	scopes := agentScopes(g.allowedScopes(name, layer, false, scopeOrder))
	if len(scopes) == 0 {
		return layer, "", refusal.New(refusal.ScopeNotAllowed, name)
	}
	scopes = dialogAnswers(withAllProjects(scopes, g.allProjectsOffered(s.v, e.Cwd, name, layer, false, nil)))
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
		return layer, "", fail(err)
	}
	if g.callGone() {
		// The client cancelled as the user answered: nothing is stored or granted.
		return layer, "", errCallCancelled()
	}
	if denyAt := len(scopes); i >= denyAt { // the last answer is "Don't allow"
		return layer, "", declined("denied")
	}
	return layer, scopes[i], nil
}

// generateStore makes the key pair exactly like ssh-keygen and stores it in one
// locked write that never replaces, then audits it (`ssh-keygen`, by the agent,
// the fingerprint and never the key). The caller wipes pair.private.
func (g *globals) generateStore(s *session, layer vault.Layer, name, pubName, reason string) (sshPair, error) {
	pair, err := generateSSHPair(name, name+"@qbit-vault")
	if err != nil {
		return sshPair{}, refusal.New(refusal.Internal, "")
	}
	if _, err := s.v.PutPairWithGrants(layer, pair.records(name, pubName), false, newGrantsEditor()); err != nil {
		pair.private.Wipe()
		var exists vault.ExistsError
		if errors.As(err, &exists) {
			// A set stored a name while the user was answering: it wins.
			return sshPair{}, refusal.New(refusal.Internal, "").
				WithMessage(exists.Name + " changed while it was being asked; ask again").WithRetryable(true)
		}
		return sshPair{}, asRefusal(mapErr(err, name))
	}
	g.record(io.Discard, audit.Record{Event: audit.EventSSHKeygen, Names: []string{name, pubName}, Layer: auditLayer(layer),
		By: auditByAgent, Reason: reason, Detail: "ed25519 " + pair.fingerprint})
	return pair, nil
}

// grantGeneratedStep is grantGenerated; tests replace it to make the grant
// step fail in the ways it can (a typed refusal, a failure that also breaks
// the rollback).
var grantGeneratedStep = (*globals).grantGenerated

// grantGenerated creates the permission the user chose, for the record that
// was just stored in layer (found there, not by what the working directory
// resolves the name to), through the prompt-token path of a capture.
func (g *globals) grantGenerated(e broker.Envelope, s *session, layer vault.Layer, name string, answer grants.Scope) (grants.Grant, error) {
	scope, ttl := answerGrant(answer)
	en, err := findEntry(s, name, layerFlags{global: !layer.Project, project: layer.Project}, e.Cwd)
	if err != nil {
		return grants.Grant{}, err
	}
	en.Record.Value.Wipe()
	cmd := quiet()
	req := g.grantRequest(en.Name, layer, en.Record.ID, scope, cmp.Or(ttl, noTTLOverride), en.Record.Sensitive)
	hash, err := g.promptToken(cmd, s, req)
	if err != nil {
		return grants.Grant{}, err
	}
	gr, err := g.createVia(cmd, s, req, hash, "")
	if err != nil {
		return grants.Grant{}, err
	}
	g.record(io.Discard, audit.Record{Event: audit.EventPrompt, Names: []string{name}, Scope: string(scope), Outcome: "issued"})
	return gr, nil
}

// generateGrant creates the grant for the pair that was just stored. If that
// fails the pair is rolled back, so the agent is never left with a key it was
// not told about and cannot use. The refusal is the grant step's own, type and
// retryability included, so a permanent fault is not retried in a loop of
// dialogs; a failure the step did not type is the retryable `internal`
// refusal that says nothing was kept. Nothing is logged: the cause (its
// refusal type, never a value) is in the detail of the audit record.
func (g *globals) generateGrant(e broker.Envelope, s *session, layer vault.Layer, name, pubName string, scope grants.Scope, reason string) (grants.Grant, error) {
	gr, err := grantGeneratedStep(g, e, s, layer, name, scope)
	if err == nil {
		return gr, nil
	}
	out := grantCauseRefusal(err)
	cause := string(out.Type)
	// One locked write removes both records. No grants editor: the grants file
	// may be what failed, and a grant for the removed record, if one was made,
	// is bound to its id and cannot apply to a later key of the same name.
	if _, rerr := s.v.RemoveManyWithGrants(layer, []string{name, pubName}, nil); rerr != nil {
		// The key is stored and not granted: say so in the audit (a warning,
		// not a removal) and push what was stored.
		g.record(io.Discard, audit.Record{Event: audit.EventWarning, Names: []string{name, pubName}, Layer: auditLayer(layer),
			By: auditByAgent, Reason: reason, Detail: detailRollbackFailed + "; cause: " + cause})
		g.pushAfter(context.Background(), stderrOf(g), s)
		return grants.Grant{}, refusal.New(refusal.Internal, name).
			WithMessage(name + " was stored but could not be granted or removed; ask the user to run 'qbit-vault ssh-rm " + name + "'")
	}
	g.record(io.Discard, audit.Record{Event: audit.EventSSHRm, Names: []string{name, pubName}, Layer: auditLayer(layer),
		By: auditByAgent, Reason: reason, Detail: detailRolledBack + "; cause: " + cause})
	g.pushAfter(context.Background(), stderrOf(g), s)
	return grants.Grant{}, out
}

// grantCauseRefusal is the refusal that answers a failed grant after the
// rollback: the step's own when it is typed, else the generic retryable one.
// A retryable answer carries the fixed hint that nothing was stored.
func grantCauseRefusal(err error) refusal.Refusal {
	var rf refusal.Refusal
	if errors.As(err, &rf) {
		return rf
	}
	return refusal.New(refusal.Internal, "").WithMessage(msgGenerateNotGranted).WithRetryable(true).WithHint(hintGenerateRolledBack)
}
