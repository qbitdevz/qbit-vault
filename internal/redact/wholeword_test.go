package redact

import (
	"bytes"
	"encoding/base64"
	"errors"
	"testing"

	"github.com/qbitdevz/qbit-vault/internal/secret"
)

const shortVal = "admin" // 5 bytes: no TESTSECRET_ fixture fits

func newWord(t testing.TB, values ...secret.Secret) *Redactor {
	t.Helper()
	r, err := NewWholeWordShort(values)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestWholeWordShortMatchesOnlyStandaloneShortValues(t *testing.T) {
	const tk = "[REDACTED:API_KEY]"
	enc := base64.StdEncoding.EncodeToString([]byte(shortVal))
	cases := []struct{ in, want string }{
		{"admin", tk},
		{"the user is admin.", "the user is " + tk + "."},
		{"user=admin&x", "user=" + tk + "&x"},
		{"`admin`", "`" + tk + "`"},
		{"admin admin", tk + " " + tk},
		{"¿admin?", "¿" + tk + "?"},
		{"administrador", "administrador"},
		{"superadmins", "superadmins"},
		{"admin_x", "admin_x"},
		{"x_admin", "x_admin"},
		{"admin9", "admin9"},
		{"9admin", "9admin"},
		{"adminñ", "adminñ"},
		{"ñadmin", "ñadmin"},
		{"adminé", "adminé"},
		{"admi", "admi"},
		{"xadmin admin", "xadmin " + tk},
		{"basic " + enc, "basic " + tk},
		{"basic x" + enc, "basic x" + enc},
		{"admin\xff", tk + "\xff"}, // invalid UTF-8 is not a word rune
	}
	for _, c := range cases {
		r := newWord(t, sec("API_KEY", shortVal))
		out, _ := r.Bytes([]byte(c.in))
		if !bytes.Equal(out, []byte(c.want)) {
			t.Errorf("%q: got %q, want %q", c.in, out, c.want)
		}
	}
}

func TestWholeWordShortKeepsSubstringMatchingForLongValues(t *testing.T) {
	r := newWord(t, sec("API_KEY", fixture), sec("SHORT_KEY", shortVal))
	out, n := r.Bytes([]byte("xx" + fixture + "yy administrador"))
	if want := "xx[REDACTED:API_KEY]yy administrador"; string(out) != want || n != 1 {
		t.Fatalf("got %q n=%d", out, n)
	}
	// A prefix cut of a long value is still matched at the end of the buffer.
	out, n = r.Bytes([]byte("tail " + fixture[:10]))
	if n != 1 || bytes.Contains(out, []byte(fixture[:10])) {
		t.Fatalf("cut long value: %q n=%d", out, n)
	}
}

// New is unchanged: a short value is a plain substring match.
func TestNewStillMatchesShortValuesInsideWords(t *testing.T) {
	r := mustNew(t, sec("API_KEY", shortVal))
	out, n := r.Bytes([]byte("administrador admi"))
	if want := "[REDACTED:API_KEY]istrador [REDACTED:API_KEY]"; n != 2 || string(out) != want {
		t.Fatalf("got %q n=%d", out, n)
	}
}

// A pattern that a long value also yields stays a substring match.
func TestWholeWordShortSharedPatternStaysSubstring(t *testing.T) {
	r := newWord(t, sec("SHORT_KEY", shortVal), sec("LONG_KEY", shortVal+"12345"))
	out, n := r.Bytes([]byte("xadmin12345y"))
	if n != 1 || string(out) != "x[REDACTED:LONG_KEY]y" {
		t.Fatalf("got %q n=%d", out, n)
	}
}

func TestWholeWordShortWarningsAndStreamFailClosed(t *testing.T) {
	r := newWord(t, sec("API_KEY", shortVal))
	if w := r.Warnings(); len(w) != 1 || w[0] != "API_KEY" {
		t.Fatalf("warnings = %v", w)
	}
	var sink bytes.Buffer
	w := r.Writer(&sink)
	if _, err := w.Write([]byte("admin")); !errors.Is(err, ErrWiped) {
		t.Fatalf("stream write err = %v", err)
	}
	if sink.Len() != 0 {
		t.Fatal("the stream let bytes through")
	}
	r.Wipe()
	if out, n := r.Bytes([]byte("admin")); out != nil || n != 0 {
		t.Fatal("a wiped redactor must fail closed")
	}
}

// A side of the match needs a boundary only where the value ends in a word
// character: a value that starts or ends with punctuation still matches
// when a letter touches that punctuation.
func TestWholeWordShortPunctuationEdgeNeedsNoBoundary(t *testing.T) {
	tk := "[REDACTED:PW]"
	for in, want := range map[string]string{
		"p@ss!x":  tk + "x",
		"x!p@ss!": "x!" + tk,
		"ap@ss!":  "ap@ss!", // the word edge "p" touches "a"
		"!p@ssx":  "!p@ssx", // not the value
	} {
		r := newWord(t, sec("PW", "!p@ss!"[1:]))
		out, _ := r.Bytes([]byte(in))
		if string(out) != want {
			t.Errorf("%q: got %q, want %q", in, out, want)
		}
	}
}

// A preceding escape (%XX, \n, \uXXXX) is punctuation, and so is an
// encoded value's own trailing %XX: neither counts as a word character.
func TestWholeWordShortEscapesAreBoundaries(t *testing.T) {
	tk := "[REDACTED:PW]"
	r := newWord(t, sec("PW", "p@ss!"))
	for in, want := range map[string]string{
		"q=hello%20p%40ss%21": "q=hello%20" + tk,
		"p%40ss%21x":          tk + "x",
		`"line\np@ss!"`:       `"line\n` + tk + `"`,
		`"\u00e9p@ss!"`:       `"\u00e9` + tk + `"`,
		"hello%2p%40ss%21":    "hello%2p%40ss%21", // not a whole escape: "2p" is inside a word
		"xp%40ss%21":          "xp%40ss%21",
	} {
		out, _ := r.Bytes([]byte(in))
		if string(out) != want {
			t.Errorf("%q: got %q, want %q", in, out, want)
		}
	}
}

func TestWholeWordShortSharedPatternBothOrders(t *testing.T) {
	for _, vs := range [][]secret.Secret{
		{sec("SHORT", "abcdef"), sec("LONG", `"abcdef"`)},
		{sec("LONG", `"abcdef"`), sec("SHORT", "abcdef")},
	} {
		if _, n := newWord(t, vs...).Bytes([]byte("xabcdefy")); n != 1 {
			t.Fatalf("shared pattern lost substring match")
		}
	}
}

func TestWholeWordShortStreamCloseFailsClosed(t *testing.T) {
	var sink bytes.Buffer
	w := newWord(t, sec("API_KEY", shortVal)).Writer(&sink)
	if err := w.Close(); !errors.Is(err, ErrWiped) || sink.Len() != 0 {
		t.Fatalf("close err=%v sink=%d", err, sink.Len())
	}
}

// Scripts written without spaces have no word boundary to wait for: a short
// value typed right against them still matches.
func TestWholeWordShortUnspacedScriptsAreBoundaries(t *testing.T) {
	tk := "[REDACTED:API_KEY]"
	r := newWord(t, sec("API_KEY", shortVal))
	for in, want := range map[string]string{
		"密码是admin":   "密码是" + tk,
		"adminです":    tk + "です",
		"รหัสadmin":  "รหัส" + tk,
		"パスワードadmin": "パスワード" + tk,
		"adminé":     "adminé", // a spaced script stays a word
	} {
		out, _ := r.Bytes([]byte(in))
		if string(out) != want {
			t.Errorf("%q: got %q, want %q", in, out, want)
		}
	}
}
