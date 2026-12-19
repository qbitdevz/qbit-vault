package prompt

import (
	"context"
	"testing"
)

type closeCounter struct{ closed int }

func (*closeCounter) Write(p []byte) (int, error)                { return len(p), nil }
func (*closeCounter) ReadLine(context.Context) ([]byte, error)   { return nil, ErrCancelled }
func (*closeCounter) ReadHidden(context.Context) ([]byte, error) { return nil, ErrCancelled }
func (c *closeCounter) Close() error                             { c.closed++; return nil }

// The terminal backend says whether it could ask without asking anything: the
// unlock gate uses it to not wait for another process's dialog it could not
// have shown itself.
func TestTerminalBackendAvailable(t *testing.T) {
	term := &closeCounter{}
	b := New(func() (Terminal, error) { return term, nil })
	if a, ok := b.(interface{ Available() bool }); !ok || !a.Available() || term.closed != 1 {
		t.Fatalf("a terminal that opens: available=%v closed=%d", ok, term.closed)
	}
	none := New(func() (Terminal, error) { return nil, ErrNoTerminal })
	if none.(interface{ Available() bool }).Available() {
		t.Fatal("no terminal is not available")
	}
}
