package prompt

import (
	"context"
	"sync"
	"sync/atomic"
)

// Contexter is a backend whose dialogs can end with a context: a native
// helper is killed and a terminal read stops, and the call fails with
// ErrCancelled. The prompt timeout still applies on top of it.
type Contexter interface {
	// WithContext returns the backend with every dialog bound to ctx.
	WithContext(ctx context.Context) Backend
}

// Bind binds b's dialogs to ctx when b supports it, so a tool call that the
// client cancels closes its dialog. Any other backend is returned as it is.
func Bind(ctx context.Context, b Backend) Backend {
	if c, ok := b.(Contexter); ok {
		return c.WithContext(ctx)
	}
	return b
}

// base is the context a dialog derives its timeout from.
func base(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

// dialogs is the process-wide turn for a dialog: size one.
var dialogs = make(chan struct{}, 1)

// waiting is how many calls are inside AcquireDialog, queued for the turn.
var waiting atomic.Int32

// DialogsWaiting is how many calls are queued for the dialog turn: the ones
// blocked in AcquireDialog behind the call that holds it. Tests use it to know
// that a call is waiting behind an open dialog without sleeping.
func DialogsWaiting() int { return int(waiting.Load()) }

// AcquireDialog waits for the turn to open a dialog, so two tool calls never
// show two dialogs at once. It returns when the turn is free or ctx ends
// (then with ctx.Err()). A ctx that has ended never gets the turn, even when it
// is free: a select with both cases ready picks one at random, which let a
// call cancelled while it waited take the turn the moment the holder released
// it and open its dialog (S5). release gives the turn back; calling it again does
// nothing. Hold it for the whole interaction of one call and never while
// holding a vault or grants lock.
func AcquireDialog(ctx context.Context) (release func(), err error) {
	waiting.Add(1)
	defer waiting.Add(-1)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	select {
	case dialogs <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	var once sync.Once
	release = func() { once.Do(func() { <-dialogs }) }
	// The turn and the end of ctx may have been ready together: the end wins.
	if err := ctx.Err(); err != nil {
		release()
		return nil, err
	}
	return release, nil
}
