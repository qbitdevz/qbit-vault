package cli

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"io"
	"slices"
	"strings"

	"github.com/qbitdevz/qbit-vault/internal/audit"
	"github.com/qbitdevz/qbit-vault/internal/broker"
	"github.com/qbitdevz/qbit-vault/internal/grants"
	"github.com/qbitdevz/qbit-vault/internal/prompt"
	"github.com/qbitdevz/qbit-vault/internal/refusal"
	"github.com/qbitdevz/qbit-vault/internal/secret"
	"github.com/qbitdevz/qbit-vault/internal/vault"
)

const msgNoPrompt = "Nobody can answer here (no terminal or desktop session). Run it from a terminal."

// gaveUp reports a prompt the user cancelled, let time out or answered no.
func gaveUp(err error) bool {
	var ce codedError
	return errors.Is(err, prompt.ErrCancelled) || errors.Is(err, prompt.ErrTimeout) ||
		(errors.As(err, &ce) && ce.code == "cancelled")
}

// asked is one field of a request and where it stands before the prompt.
type asked struct {
	f broker.Field
	// recordName is the record's own name once the field resolves: the name
	// asked, or the record's name when the name asked is an alias. Grants are
	// stored under it.
	recordName string
	exists     bool
	layer      vault.Layer
	recordID   string
	sensitive  bool
	// kind is what a new field is stored as, "secret" or "text": the user's
	// answer to the Kind question, never the request's hint.
	kind     string
	binaries []string // the record's allowlist; none for a value not saved yet
	layers   []string // layer keys the value lives in or could be saved in
	value    []byte
	// picked is the stored name the user chose for this field in the pick
	// question: the request goes on as a request for it, and the response says
	// to use it. Empty when the field was asked by its own name.
	picked string
	// moveFrom is the project layer picked (an entry of another project) that
	// moves to the global layer when the request is confirmed (movePicked).
	moveFrom *vault.Layer
}

// Request is CONTRACT.md § request (R-API-02, R-CAP-02..05, R-CAP-08/09):
// one out-of-band prompt for every field. Fields whose name does not resolve
// from cwd get a box (masked for secret, visible for text) after one layer
// question; then one scope menu covers all of them, offering only scopes
// every field allows. It is all-or-nothing: nothing is stored or granted
// unless the user completes every step. The response is the same whether a
// value existed, so the model cannot enumerate the vault. A decline or
// cancel starts the cooldown of every name in the request, for the session
// and, briefly, for every session in the layers it could live in.
func (b *cliBackend) Request(ctx context.Context, e broker.Envelope, r broker.RequestRequest) (broker.RequestResponse, error) {
	g := b.bound(e)
	g.ctx = ctx
	g.unlock = agentUnlock{layer: r.SuggestedLayer}
	loc := g.loc()
	for _, f := range r.Fields {
		g.unlock.names = append(g.unlock.names, f.Name)
	}
	s, err := g.openSession()
	if err != nil {
		return broker.RequestResponse{}, asRefusal(err)
	}
	// After a hand-off (S5) the detached store owns the session, the dialog
	// turn and the typed values: this call must not release them.
	handedOff := false
	defer func() {
		if !handedOff {
			s.close()
		}
	}()
	cmd := quiet()

	// Refused before any name is resolved, so the answer cannot tell whether
	// a name exists (R-API-02).
	proj, perr := vault.ProjectLayer(e.Cwd)
	inProject := perr == nil
	if perr != nil && !errors.Is(perr, vault.ErrNoProject) {
		return broker.RequestResponse{}, asRefusal(mapErr(perr, ""))
	}
	if r.SuggestedLayer == "project" && !inProject {
		return broker.RequestResponse{}, refusal.New(refusal.NoProject, "")
	}

	// A new value would be offered the project layer: while it is paused
	// (its repository changed) nothing is asked, so no value is typed for a
	// layer that refuses it. Names already stored resolve as usual.
	if inProject {
		for _, f := range r.Fields {
			rec, _, rerr := s.v.Resolve(f.Name, e.Cwd)
			if rerr == nil {
				rec.Value.Wipe()
			}
			if errors.Is(rerr, vault.ErrNotFound) || r.SuggestedLayer == "project" {
				if err := pausedLayer(s.v, proj, f.Name); err != nil {
					return broker.RequestResponse{}, asRefusal(err)
				}
				break
			}
		}
	}

	// resolveFields says which names exist and which need a value. It runs
	// again once this call has the dialog turn: a SAVE form that outlived its
	// call may have stored them while this call waited (S5).
	var fields, fresh []*asked
	resolveFields := func() error {
		fields, fresh = make([]*asked, len(r.Fields)), nil
		for i, f := range r.Fields {
			a := &asked{f: f}
			rec, l, rerr := s.v.Resolve(f.Name, e.Cwd)
			switch {
			case rerr == nil:
				rec.Value.Wipe()
				a.exists, a.layer, a.recordID, a.sensitive = true, l, rec.ID, rec.Sensitive
				a.recordName = rec.Name
				a.binaries = rec.Binaries
				a.layers = []string{l.Key()}
			case errors.Is(rerr, vault.ErrNotFound):
				fresh = append(fresh, a)
				a.layers = []string{vault.Global().Key()}
				if inProject {
					a.layers = append(a.layers, proj.Key())
				}
			default:
				return asRefusal(mapErr(rerr, f.Name))
			}
			on, err := g.coolingDownIn(s, f.Name, a.layers)
			if err != nil {
				return asRefusal(err)
			}
			if on {
				return refusal.New(refusal.RateLimited, f.Name)
			}
			fields[i] = a
		}
		return nil
	}
	if err := resolveFields(); err != nil {
		return broker.RequestResponse{}, err
	}
	defer func() {
		if !handedOff {
			for _, a := range fields {
				clear(a.value)
			}
		}
	}()
	// A generation of a name that is not stored is its own dialog (S10); a name
	// that is stored is asked for like any stored name, so a request for it
	// never makes a key.
	if r.Generate != "" {
		if len(fields) != 1 { // the wire validation refuses this; a guard, not a path
			return broker.RequestResponse{}, refusal.New(refusal.Internal, "").WithMessage("invalid request: generate").WithHint(refusal.HintBadRequest)
		}
		if !fields[0].exists {
			return g.requestGenerate(e, r, s, fields[0], proj, inProject)
		}
	}
	ask, err := g.backend()
	if err != nil {
		return broker.RequestResponse{}, refusal.New(refusal.Internal, "").WithMessage(msgNoPrompt)
	}
	// One dialog at a time across the calls of this server. No vault or
	// grants lock is held here: each mutation below takes its own.
	release, err := g.takeDialogTurn()
	if err != nil {
		return broker.RequestResponse{}, err
	}
	defer func() {
		if !handedOff {
			release()
		}
	}()
	if err := resolveFields(); err != nil {
		return broker.RequestResponse{}, err
	}
	// A call that ended while it waited for its turn opens no form: only a
	// form already open may outlive its call (S5).
	if g.callGone() {
		return broker.RequestResponse{}, errCallCancelled()
	}
	// What is already stored that may be each new name (S3): the question of
	// the pick below, and the agent after a decline (S2) is told the names
	// this cwd resolves.
	similar := similarStored(s.v, e.Cwd, fresh)
	declined := func(outcome string) error {
		for _, a := range fields {
			g.coolDownIn(s, a.f.Name, a.layers)
		}
		g.record(io.Discard, audit.Record{Event: audit.EventPrompt, Names: namesOf(fields), Outcome: outcome, Detail: viaFields(fields)})
		r := refusal.New(refusal.UserDeclined, firstName(fields))
		if names := similar.names(); len(names) > 0 {
			r = r.WithMessage(r.Message + "; similar stored names: " + strings.Join(names, ", "))
		}
		return r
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

	// A new name that has stored candidates is first asked which of them it is,
	// or that it is new (S3). What the user picked is a stored name from here on.
	if len(fresh) > 0 {
		var perr error
		if fresh, perr = g.pickStored(ask, loc, e, r, s.v, fresh, similar); perr != nil {
			var rf refusal.Refusal
			if errors.As(perr, &rf) {
				return broker.RequestResponse{}, rf
			}
			return broker.RequestResponse{}, fail(perr)
		}
	}

	// The layer of the new values, asked once.
	layer := vault.Global()
	if len(fresh) > 0 && inProject {
		def := 0
		if r.SuggestedLayer == "project" {
			def = 1
		}
		i, err := ask.Choose(loc.T("q.where_saved", strings.Join(namesOf(fresh), ", ")), layerOptions(loc, proj), def)
		if err != nil {
			return broker.RequestResponse{}, fail(err)
		}
		if i == 1 {
			layer = proj
		}
	}
	// What each new name is, asked of the user: the request's kind and the
	// name only preselect (S6). A text entry is not checked in prompts, so
	// this stays the user's decision.
	for _, a := range fresh {
		k, err := askKind(ask, loc, a.f.Name, defaultKind(a.f.Name, a.f.Kind, nil))
		if err != nil {
			return broker.RequestResponse{}, fail(err)
		}
		a.kind = k
	}
	var stored []string
	for _, a := range fields {
		if a.exists {
			stored = append(stored, cmp.Or(a.picked, a.f.Name))
		}
	}
	reqs := make([]prompt.SecretRequest, len(fresh))
	for i, a := range fresh {
		a.layer = layer
		reqs[i] = prompt.SecretRequest{Name: a.f.Name, Reason: r.Reason, Host: hostOf(e.Session), Session: e.Session,
			Project: layerRequest(layer), Label: a.f.Label, Visible: a.kind == "text",
			Description: a.f.Description, Stored: stored,
			OffConvention: !followsNamingConvention(a.f.Name)}
		if len(fresh) > 1 {
			reqs[i].Field, reqs[i].Fields = i+1, len(fresh)
		}
	}
	// The values of the new names: one form where the backend has one
	// (R-CAP-08), else one box per field; each value is checked and reviewed,
	// then the same-value question closes the capture. Dialog errors come back
	// as they are, a refusal as the refusal.
	capture := func(ask prompt.Backend) error {
		var secs []secret.Secret
		if fm, ok := ask.(prompt.Former); ok && len(fresh) > 1 {
			var ferr error
			if secs, ferr = fm.Form(reqs); ferr != nil && !errors.Is(ferr, prompt.ErrNoForm) {
				return ferr
			}
			defer func() {
				for _, s := range secs {
					s.Wipe()
				}
			}()
		}
		for i, a := range fresh {
			var sec secret.Secret
			if secs != nil {
				sec = secs[i]
			} else {
				var err error
				if sec, err = ask.Secret(reqs[i]); err != nil {
					return err
				}
			}
			raw := sec.Reveal()
			sec.Wipe()
			a.value = bytes.Clone(bytes.TrimSpace(raw))
			clear(raw)
			switch {
			case len(a.value) == 0:
				return refusal.New(refusal.Internal, "").WithMessage("empty value")
			case len(a.value) > maxValueBytes:
				return refusal.New(refusal.Internal, "").WithMessage("value too large")
			}
			reviewed, err := reviewValue(ask, loc, a.f.Name, a.value)
			clear(a.value)
			if err != nil {
				return err
			}
			a.value = reviewed
		}

		// The same value twice, or the value of another secret of the layer: one
		// question for the whole form, after every box and before anything is
		// stored. Declining is declining the capture, with the usual cooldown.
		typed := make([]typedValue, len(fresh))
		for i, a := range fresh {
			typed[i] = typedValue{name: a.f.Name, layer: layer, value: a.value}
		}
		found, ferr := s.sameValues(typed)
		if ferr != nil {
			return asRefusal(mapErr(ferr, ""))
		}
		return confirmSameValues(ask, loc, found)
	}
	failCapture := func(err error) error {
		var rf refusal.Refusal
		if errors.As(err, &rf) {
			return rf
		}
		return fail(err)
	}
	var captureErr error
	if det := b.detachable(ask, len(fresh) > 0); det != nil && det.start() {
		// The call may end while the form is open: the form then goes on
		// without it (S5). It runs on goroutines bound to the server, not to
		// the call; the call waits for it or for its own end, whichever is first.
		dask, derr := g.backendIn(det.ctx)
		if derr != nil {
			det.done()
			return broker.RequestResponse{}, refusal.New(refusal.Internal, "").WithMessage(msgNoPrompt)
		}
		outcome := make(chan error, 1)
		go func() {
			defer det.done()
			outcome <- capture(dask)
		}()
		handOff := func() bool {
			if !det.start() {
				return false // the server is stopping
			}
			handedOff = true
			dg := *g
			dg.ctx = det.ctx
			go func() {
				defer det.done()
				dg.storeAfterCall(s, release, fresh, layer, outcome)
			}()
			return true
		}
		select {
		case captureErr = <-outcome:
			if captureErr == nil && g.callGone() {
				outcome <- nil // the user submitted as the call ended
				if handOff() {
					return broker.RequestResponse{}, errCallCancelled()
				}
				<-outcome
			}
		case <-g.ctx.Done():
			if handOff() {
				return broker.RequestResponse{}, errCallCancelled()
			}
			captureErr = <-outcome
		}
	} else {
		captureErr = capture(ask)
	}
	if captureErr != nil {
		return broker.RequestResponse{}, failCapture(captureErr)
	}

	// One scope for all: only those every field allows.
	scopes := scopeOrder
	for _, a := range fields {
		scopes = intersect(scopes, g.allowedScopes(a.f.Name, a.layer, a.sensitive, scopeOrder))
	}
	if len(scopes) == 0 {
		return broker.RequestResponse{}, refusal.New(refusal.ScopeNotAllowed, firstName(fields))
	}
	// suggested_scope is a hint only: the question preselects once.
	scopes = agentScopes(scopes)
	if len(scopes) == 0 {
		return broker.RequestResponse{}, refusal.New(refusal.ScopeNotAllowed, firstName(fields))
	}
	// all_projects only when every field qualifies; it is offered, never preselected.
	offerAll := len(fields) > 0
	for _, a := range fields {
		offerAll = offerAll && g.allProjectsOffered(s.v, e.Cwd, a.f.Name, a.layer, a.sensitive, a.binaries)
	}
	scopes = dialogAnswers(withAllProjects(scopes, offerAll))
	opts, def := scopeLabels(loc, scopes, grants.ScopeOnce, true) // once preselected, even next to session
	items := make([]allowItem, 0, len(fields))
	for _, a := range fields {
		it := layerItem(loc, a.f.Name, a.layer)
		if a.recordName != "" && a.recordName != a.f.Name {
			// Asked by an alias: the user approves a secret, so the dialog says
			// which one ("ALIAS (NAME)").
			it.name = a.f.Name + " (" + a.recordName + ")"
		}
		if a.exists && len(fields) > 1 {
			it.saved = true
		}
		items = append(items, it)
	}
	requester := prompt.RequesterIn(loc, hostOf(e.Session), "")
	i, err := prompt.ChooseGrid(ask, allowQuestionOf(loc, requester, items, r.Reason), allowGrid(loc, requester, items, r.Reason), append(opts, denyOption(loc)), def)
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
	scope, ttl := answerGrant(scopes[i])

	// The entries of other projects the user picked move now, the request being
	// confirmed (nothing moved if the user cancelled or denied above), together
	// with the storing of the new values: one write, so all or nothing.
	names := namesOf(fresh)
	recs := make(map[string]vault.Record, len(fresh))
	for _, a := range fresh {
		recs[a.f.Name] = vault.Record{Value: secret.New(a.f.Name, a.value), Kind: a.kind, Description: a.f.Description}
	}
	moves := moveItems(fields)
	wrote := len(moves) > 0 || len(fresh) > 0
	here := vault.Layer{}
	if inProject {
		here = proj
	}
	var (
		res  vault.GrantsResult
		werr error
	)
	if wrote {
		res, werr = s.v.MoveManyAndPut(here, moves, vault.Global(), layer, names, recs, newGrantsEditor())
	}
	for _, rec := range recs {
		rec.Value.Wipe()
	}
	var (
		mverr  vault.MoveError
		exists vault.ExistsError
	)
	switch {
	case errors.As(werr, &mverr):
		return broker.RequestResponse{}, moveRefusal(mverr.Name, mverr.Err)
	case errors.As(werr, &exists):
		// A `set` stored it while the user was answering: it wins.
		return broker.RequestResponse{}, refusal.New(refusal.Internal, "").
			WithMessage(exists.Name + " changed while it was being asked; ask again").WithRetryable(true)
	case werr != nil:
		return broker.RequestResponse{}, asRefusal(mapErr(werr, ""))
	}
	// The write is done: what follows cannot fail. Its records come first, and
	// the ids the grants bind to came out of the write itself, so nothing
	// resolves again.
	g.movedPicked(fields, res.IDs)
	if len(fresh) > 0 {
		for _, a := range fresh {
			a.recordID, a.recordName = res.IDs[a.f.Name], a.f.Name
		}
		g.record(io.Discard, audit.Record{Event: audit.EventCapture, Names: names, Layer: auditLayer(layer), By: "agent", Reason: r.Reason})
	}
	if wrote {
		g.pushAfter(context.Background(), stderrOf(g), s)
	}

	out := broker.RequestResponse{OK: true}
	for _, a := range fields {
		// Under the record's own name, so `revoke NAME` ends it whichever name
		// the agent asked with; the ref below keeps the name asked.
		req := g.grantRequest(cmp.Or(a.recordName, a.f.Name), a.layer, a.recordID, scope, ttl, a.sensitive)
		hash, err := g.promptToken(cmd, s, req)
		if err != nil {
			return broker.RequestResponse{}, asRefusal(err)
		}
		gr, err := g.createVia(cmd, s, req, hash, viaField(a))
		if err != nil {
			return broker.RequestResponse{}, asRefusal(err)
		}
		if len(out.Refs) == 0 {
			out.Grant = broker.GrantInfo{Scope: string(gr.Scope), ExpiresAt: expiryText(gr.ExpiresAt)}
		}
		ref := broker.Ref{Name: a.f.Name, Ref: "secret://" + a.f.Name, Layer: layerName(a.layer)}
		if a.picked != "" {
			// The name asked does not resolve: the agent uses the stored one.
			ref.Ref, ref.Use = "secret://"+a.picked, a.picked
		}
		out.Refs = append(out.Refs, ref)
	}
	g.record(io.Discard, audit.Record{Event: audit.EventPrompt, Names: namesOf(fields), Scope: string(scope), Outcome: "issued", Detail: viaFields(fields)})
	if r.Single {
		out.Ref, out.Layer, out.Use = out.Refs[0].Ref, out.Refs[0].Layer, out.Refs[0].Use
	}
	return out, nil
}

// viaFields is the audit note of the fields asked by an alias, "via alias:
// ALIAS -> NAME[, ...]", or "" when each was asked by its own name or is new.
func viaFields(fields []*asked) string {
	names, recs := make([]string, len(fields)), make([]string, len(fields))
	var picked []string
	for i, a := range fields {
		names[i], recs[i] = a.f.Name, a.recordName
		if a.picked != "" {
			recs[i] = "" // a pick is not an alias
			picked = append(picked, a.f.Name+" -> "+a.picked)
		}
	}
	return joinNotes(viaNames(names, recs), pickedNote(picked))
}

// viaField is viaFields of one field: its audit note for the grant.
func viaField(a *asked) string { return viaFields([]*asked{a}) }

// pickedNote is the audit note of the names the user picked in the pick
// question, "picked stored name: ASKED -> STORED[, ...]", or "".
func pickedNote(pairs []string) string {
	if len(pairs) == 0 {
		return ""
	}
	return "picked stored name: " + strings.Join(pairs, ", ")
}

// joinNotes joins the audit notes that are not empty.
func joinNotes(notes ...string) string {
	var out []string
	for _, n := range notes {
		if n != "" {
			out = append(out, n)
		}
	}
	return strings.Join(out, "; ")
}

// auditStoredAfterCall is the detail of the capture a form stored once its
// call had ended.
const auditStoredAfterCall = "stored after the call ended"

// auditStoreFailed is the detail of the capture whose store failed after its
// call had ended: the user submitted the form and nothing was saved.
const auditStoreFailed = "store after the call ended failed"

// detachable is the detacher that may keep the SAVE form of this call alive
// after the call ends, or nil: a one-shot process cannot outlive its call, the
// terminal backend shares its screen with the host that cancelled (its input
// would go to both), and there is no form without a new name. Permission
// dialogs and the unlock dialog never detach.
func (b *cliBackend) detachable(ask prompt.Backend, hasForm bool) *detacher {
	if b.detach == nil || !hasForm || ask.Name() == prompt.TerminalName || b.detach.ctx.Err() != nil {
		return nil
	}
	return b.detach
}

// storeAfterCall finishes a SAVE form whose call ended (S5): it waits for the
// form (bound to the server, and so to the dialog timeout of its backend and
// the server's life), and when the user submitted it stores the values with
// the same PutMissing as a live call, which never replaces: a name stored
// meanwhile is skipped. It creates no grant and issues no prompt token. When
// the user cancels or the form times out nothing is stored and, as for any
// cancelled call, nothing is audited or cooled down. It owns the session, the
// dialog turn and the typed values from the hand-off and gives them all back.
func (g *globals) storeAfterCall(s *session, release func(), fresh []*asked, layer vault.Layer, outcome <-chan error) {
	defer s.close()
	defer release()
	defer func() {
		for _, a := range fresh {
			clear(a.value)
		}
	}()
	if err := <-outcome; err != nil {
		return
	}
	names := namesOf(fresh)
	recs := make(map[string]vault.Record, len(fresh))
	for _, a := range fresh {
		recs[a.f.Name] = vault.Record{Value: secret.New(a.f.Name, a.value), Kind: a.kind, Description: a.f.Description}
	}
	defer func() {
		for _, rec := range recs {
			rec.Value.Wipe()
		}
	}()
	stored, err := putMissingRetrying(names, func(names []string) error {
		one := make(map[string]vault.Record, len(names))
		for _, n := range names {
			one[n] = recs[n]
		}
		return s.v.PutMissing(layer, names, one)
	})
	if err != nil {
		// Nothing was written (a busy lock, a paused layer, a clash that no
		// name of the form explains): the user typed it and it is gone, so
		// say so, with the names only.
		g.record(io.Discard, audit.Record{Event: audit.EventCapture, Names: stored, Layer: auditLayer(layer), By: "agent", Detail: auditStoreFailed})
		return
	}
	if len(stored) > 0 {
		g.record(io.Discard, audit.Record{Event: audit.EventCapture, Names: stored, Layer: auditLayer(layer), By: "agent", Detail: auditStoredAfterCall})
	}
}

// putMissingRetrying calls put with names until it succeeds. A name stored
// while the form was open (ErrExists naming one of the names asked) wins and
// is dropped, and the rest goes in. It returns the names put, or those it
// still held with the error when put failed. An ErrExists that names nothing
// that can be dropped makes no progress, so it ends the loop with that error
// instead of asking the same question again: every round removes a name or
// stops.
func putMissingRetrying(names []string, put func(names []string) error) ([]string, error) {
	names = slices.Clone(names)
	for len(names) > 0 {
		err := put(names)
		if err == nil {
			return names, nil
		}
		var exists vault.ExistsError
		if !errors.As(err, &exists) || !slices.Contains(names, exists.Name) {
			return names, err
		}
		names = slices.DeleteFunc(names, func(n string) bool { return n == exists.Name })
	}
	return nil, nil
}

func namesOf(as []*asked) []string {
	out := make([]string, len(as))
	for i, a := range as {
		out[i] = a.f.Name
	}
	return out
}

func firstName(as []*asked) string {
	if len(as) == 1 {
		return as[0].f.Name
	}
	return ""
}

// intersect keeps the scopes of a that are also in b, in a's order.
func intersect(a, b []grants.Scope) []grants.Scope {
	var out []grants.Scope
	for _, x := range a {
		for _, y := range b {
			if x == y {
				out = append(out, x)
				break
			}
		}
	}
	return out
}
