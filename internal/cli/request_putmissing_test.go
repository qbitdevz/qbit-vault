package cli

import (
	"errors"
	"slices"
	"testing"

	"github.com/qbitdevz/qbit-vault/internal/vault"
)

// putMissingRetrying is the loop of storeAfterCall: a name stored while the
// form was open is skipped and the rest goes in; an error that makes no
// progress ends it instead of asking the same question again.

func TestPutMissingRetryingSkipsNamesStoredMeanwhile(t *testing.T) {
	taken := map[string]bool{"B_KEY": true, "D_KEY": true}
	var calls [][]string
	left, err := putMissingRetrying([]string{"A_KEY", "B_KEY", "C_KEY", "D_KEY"}, func(names []string) error {
		calls = append(calls, slices.Clone(names))
		for _, n := range names {
			if taken[n] {
				return vault.ExistsError{Name: n}
			}
		}
		return nil
	})
	if err != nil || !slices.Equal(left, []string{"A_KEY", "C_KEY"}) {
		t.Fatalf("left=%v err=%v", left, err)
	}
	if len(calls) != 3 || !slices.Equal(calls[2], []string{"A_KEY", "C_KEY"}) {
		t.Fatalf("calls=%v", calls)
	}
}

func TestPutMissingRetryingEverythingStoredMeanwhileStoresNothing(t *testing.T) {
	left, err := putMissingRetrying([]string{"A_KEY"}, func(names []string) error {
		return vault.ExistsError{Name: names[0]}
	})
	if err != nil || len(left) != 0 {
		t.Fatalf("left=%v err=%v", left, err)
	}
}

// An ExistsError for a name that is not one of the names asked (nothing can be
// skipped) stops with that error after one call: it can never spin.
func TestPutMissingRetryingStopsWhenSkippingMakesNoProgress(t *testing.T) {
	calls := 0
	left, err := putMissingRetrying([]string{"A_KEY", "B_KEY"}, func(names []string) error {
		calls++
		if calls > 5 {
			t.Fatal("the loop keeps asking")
		}
		return vault.ExistsError{Name: "SOMETHING_ELSE", Alias: true}
	})
	if !errors.Is(err, vault.ErrExists) || calls != 1 {
		t.Fatalf("calls=%d err=%v", calls, err)
	}
	if !slices.Equal(left, []string{"A_KEY", "B_KEY"}) {
		t.Fatalf("left=%v", left)
	}
}

func TestPutMissingRetryingReturnsAnotherErrorAtOnce(t *testing.T) {
	boom := errors.New("busy")
	calls := 0
	left, err := putMissingRetrying([]string{"A_KEY"}, func([]string) error { calls++; return boom })
	if err != boom || calls != 1 || !slices.Equal(left, []string{"A_KEY"}) {
		t.Fatalf("calls=%d left=%v err=%v", calls, left, err)
	}
}
