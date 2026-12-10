package redact

import "strings"

// identifierWords are the last `_` token of a name that says what it holds is
// an identifier (a user name, an address, an ID), not a credential.
var identifierWords = map[string]bool{
	"USER": true, "USERNAME": true, "LOGIN": true, "EMAIL": true, "EMAILS": true,
	"URL": true, "URI": true, "HOST": true, "HOSTNAME": true, "DOMAIN": true,
	"PORT": true, "ID": true, "ACCOUNT": true, "REGION": true, "ENDPOINT": true,
}

// IdentifierLike reports whether an entry of kind secret looks like an
// identifier that is not secret: the last `_` token of its name is one of
// identifierWords, or its value is shorter than 8 bytes (ShortLen). Only the
// value's length is taken, never the value, so the answer can be shown.
func IdentifierLike(name string, valueLen int) bool {
	return valueLen < ShortLen || IdentifierName(name)
}

// IdentifierName is the name half of IdentifierLike: the last `_` token of
// name is one of identifierWords. It needs no value, so it can choose the kind
// of an entry that does not exist yet.
func IdentifierName(name string) bool {
	last := name
	if i := strings.LastIndexByte(name, '_'); i >= 0 {
		last = name[i+1:]
	}
	return identifierWords[last]
}
