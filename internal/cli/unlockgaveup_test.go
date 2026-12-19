package cli

import (
	"errors"
	"fmt"
	"testing"

	"github.com/qbitdevz/qbit-vault/internal/prompt"
)

// A holder's cancel and its timeout both count as the user giving up, so the
// callers waiting for that dialog are told; any other failure does not.
func TestUserGaveUp(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want bool
	}{
		{prompt.ErrCancelled, true},
		{prompt.ErrTimeout, true},
		{fmt.Errorf("asking: %w", prompt.ErrTimeout), true},
		{prompt.ErrUnavailable, false},
		{errors.New("other"), false},
		{nil, false},
	} {
		if got := userGaveUp(tc.err); got != tc.want {
			t.Errorf("userGaveUp(%v) = %v, want %v", tc.err, got, tc.want)
		}
	}
}
