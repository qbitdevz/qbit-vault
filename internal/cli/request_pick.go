package cli

import (
	"context"
	"errors"
	"io"
	"strings"

	"github.com/qbitdevz/qbit-vault/internal/audit"
	"github.com/qbitdevz/qbit-vault/internal/broker"
	"github.com/qbitdevz/qbit-vault/internal/prompt"
	"github.com/qbitdevz/qbit-vault/internal/prompt/i18n"
	"github.com/qbitdevz/qbit-vault/internal/refusal"
	"github.com/qbitdevz/qbit-vault/internal/vault"
)

// The pick question of `request` (odd/tasks/agent-guidance.md S3): a name that
// does not resolve here and has stored candidates is first asked as "use one
// of these, or it is new", before any layer, value or permission question.
// A pick of a name visible here continues as a request for that name; a pick
// of another project's secret also moves it to the global layer, once the
// whole request is confirmed (movePicked). Nothing here reads a value.

// hintMoveRefused is the hint of a refused pick: fixed text, no name.
const hintMoveRefused = "Nothing was moved or stored. Tell the user why; they can rename or remove the global secret, or accept the origin of the paused project, and you can ask again."

// maxPickDescription is how many characters of a stored description the pick
// question shows.
const maxPickDescription = 120

// pickStored asks, for each new name that has candidates, which stored entry
// it is or whether it is new, in the order of fresh. It returns the names that
// are still new. The names the user answered with an entry are filled in as
// stored (exists, layer, record, picked) and left out of the result. A pick
// that cannot be carried out is a refusal and changes nothing. Dialog errors
// come back as they are.
func (g *globals) pickStored(ask prompt.Backend, loc i18n.Locale, e broker.Envelope, r broker.RequestRequest, v *vault.Vault, fresh []*asked, set similarSet) ([]*asked, error) {
	requester := prompt.RequesterIn(loc, hostOf(e.Session), "")
	var rest []*asked
	for _, a := range fresh {
		cands := set.cands[a.f.Name]
		if len(cands) == 0 {
			rest = append(rest, a)
			continue
		}
		opts := make([]string, 0, len(cands)+1)
		q := loc.T("q.pick_stored", requester, a.f.Name, prompt.Escape(r.Reason))
		moves := false
		for _, c := range cands {
			opts = append(opts, pickOption(loc, c))
			moves = moves || c.other
		}
		if moves {
			q += loc.T("q.pick_move_note")
		}
		opts = append(opts, loc.T("opt.pick_new"))
		// "It is new" is what Enter answers: nothing is used or moved by default.
		i, err := g.chooseOne(ask, q, opts, len(cands))
		if err != nil {
			return nil, err
		}
		if i < 0 || i >= len(cands) {
			rest = append(rest, a)
			continue
		}
		c := cands[i]
		if c.other {
			err = pickOther(v, e.Cwd, a, c)
		} else {
			err = pickVisible(v, e.Cwd, a, c)
		}
		if err != nil {
			return nil, err
		}
	}
	return rest, nil
}

// chooseOne is ask.Choose that gives up when the client ended the call.
func (g *globals) chooseOne(ask prompt.Backend, q string, opts []string, def int) (int, error) {
	i, err := ask.Choose(q, opts, def)
	if err == nil && g.callGone() {
		return 0, errCallCancelled()
	}
	return i, err
}

// pickOption is the answer that uses one candidate: its name, where it is
// stored and its description, escaped like any text a dialog takes from the
// vault. For another project's entry it says it is moved to the global layer.
func pickOption(loc i18n.Locale, c candidate) string {
	desc := strings.TrimSpace(c.desc)
	if r := []rune(desc); len(r) > maxPickDescription {
		desc = string(r[:maxPickDescription]) + "…"
	}
	if desc != "" {
		desc = ": " + prompt.Escape(desc)
	}
	where := whereText(loc, c.layer)
	if c.other {
		return loc.T("opt.pick_move", c.name, where, desc)
	}
	return loc.T("opt.pick_use", c.name, where, desc)
}

// pickVisible makes a the request for the stored name c, which resolves here.
func pickVisible(v *vault.Vault, cwd string, a *asked, c candidate) error {
	rec, l, err := v.Resolve(c.name, cwd)
	if err != nil {
		return asRefusal(mapErr(err, c.name)) // removed while the user answered
	}
	rec.Value.Wipe()
	a.exists, a.layer, a.recordID, a.sensitive = true, l, rec.ID, rec.Sensitive
	a.recordName, a.binaries, a.picked = rec.Name, rec.Binaries, rec.Name
	a.layers = []string{l.Key()}
	return nil
}

// pickOther makes a the request for the stored name c of another project, which
// will be moved to the global layer when the request is confirmed. It refuses,
// before anything is asked or written, a move that cannot happen: the same
// checks as Move, and a name this directory already resolves (the moved record
// would be hidden behind it).
func pickOther(v *vault.Vault, cwd string, a *asked, c candidate) error {
	global := vault.Global()
	if err := v.MoveCheck(c.name, c.layer, global); err != nil {
		return moveRefusal(c.name, err)
	}
	if rec, l, err := v.Resolve(c.name, cwd); err == nil {
		rec.Value.Wipe()
		return moveRefusal(c.name, vault.ExistsError{Name: c.name, Alias: l.Project})
	}
	from := c.layer
	a.exists, a.layer, a.sensitive = true, global, c.sensitive
	a.recordName, a.binaries, a.picked = c.name, c.binaries, c.name
	a.layers = []string{global.Key()}
	a.moveFrom = &from
	return nil
}

// moveRefusal is the refusal of a move to the global layer that cannot happen.
// The message names the secret only: not the other project, a path or a value.
func moveRefusal(name string, err error) error {
	r := refusal.New(refusal.Internal, "").WithHint(hintMoveRefused)
	var exists vault.ExistsError
	switch {
	case errors.Is(err, vault.ErrPaused):
		return r.WithMessage(name + " is in a paused project layer; it was not moved")
	case errors.As(err, &exists) && exists.Alias:
		return r.WithMessage(name + " is already used in this project; it was not moved")
	case errors.As(err, &exists):
		return r.WithMessage(name + " already exists in the global layer; it was not moved")
	case errors.Is(err, vault.ErrNotFound):
		return refusal.New(refusal.UnknownSecret, name)
	}
	return asRefusal(mapErr(err, name))
}

// movePicked moves, in one locked write each, the entries of other projects the
// user picked to the global layer, now that the whole request is confirmed, and
// audits each as the user's move through this dialog. It never overwrites. It
// then reads the moved record's id, which the grant binds to. Nothing is moved
// when a check fails; a failure after an earlier move leaves that move done
// (audited and reported by its record).
func (g *globals) movePicked(s *session, cwd string, fields []*asked) error {
	for _, a := range fields {
		if a.moveFrom == nil {
			continue
		}
		global := vault.Global()
		if _, err := s.v.MoveWithGrants(a.picked, *a.moveFrom, global, false, newGrantsEditor()); err != nil {
			return moveRefusal(a.picked, err)
		}
		g.record(io.Discard, audit.Record{Event: audit.EventMv, Names: []string{a.picked}, Layer: auditLayer(global),
			Detail: layerName(*a.moveFrom) + "->" + layerName(global) + "; via request dialog"})
		g.pushAfter(context.Background(), stderrOf(g), s)
		rec, l, err := s.v.Resolve(a.picked, cwd)
		if err != nil {
			return asRefusal(mapErr(err, a.picked))
		}
		rec.Value.Wipe()
		if l.Project {
			return moveRefusal(a.picked, vault.ExistsError{Name: a.picked, Alias: true})
		}
		a.recordID, a.moveFrom = rec.ID, nil
	}
	return nil
}
