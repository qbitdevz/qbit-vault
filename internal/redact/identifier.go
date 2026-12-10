package redact

import (
	"net/url"
	"regexp"
	"strings"
)

// identifierWords are the last `_` token of a name that says what it holds is
// an identifier (a user name, an address, an ID), not a credential.
var identifierWords = map[string]bool{
	"USER": true, "USERNAME": true, "LOGIN": true, "EMAIL": true, "EMAILS": true,
	"URL": true, "URI": true, "HOST": true, "HOSTNAME": true, "DOMAIN": true,
	"PORT": true, "ID": true, "ACCOUNT": true, "REGION": true, "ENDPOINT": true,
}

// credentialWords are `_` tokens that say a name holds a credential, wherever
// they appear in it: SLACK_WEBHOOK_URL, API_KEY_ID and DEPLOY_HOST_KEY are
// credentials even though their last token names an identifier.
var credentialWords = map[string]bool{
	"WEBHOOK": true, "TOKEN": true, "KEY": true, "APIKEY": true, "SECRET": true,
	"PASS": true, "PASSWORD": true, "PASSWD": true, "PWD": true,
	// Plurals, and CREDENTIAL itself.
	"WEBHOOKS": true, "TOKENS": true, "KEYS": true, "APIKEYS": true, "SECRETS": true,
	"PASSWORDS": true, "CREDENTIAL": true, "CREDENTIALS": true,
}

// credentialParams are parts of a URL query parameter name that say its value
// is a credential (access_token, api_key, sig, X-Amz-Signature, client_secret).
var credentialParams = []string{"token", "key", "secret", "sig", "pass", "pwd", "auth", "credential"}

// CredentialName reports whether any `_` token of name says it holds a
// credential (credentialWords). Such a name never looks like an identifier.
func CredentialName(name string) bool {
	for _, tok := range strings.Split(name, "_") {
		if credentialWords[tok] {
			return true
		}
	}
	return false
}

// paramName finds the parameter names of a URL query or fragment
// (?a=…&b=…#c=…) and of a key=value connection string (host=db password=…,
// Server=db;Password=…).
var paramName = regexp.MustCompile(`(?:^|[?&#;\s])([^=?&#;\s/]+)=`)

// CredentialValue reports whether value carries a credential: a URL with a
// password in its user info (postgres://admin:pw@db, jdbc:mysql://u:pw@db), or
// a URL query, fragment or key=value connection string with a parameter whose
// name says it is one (?access_token=…, #token=…, password=…, Password=…). A
// value of several lines that holds a URL counts too: it is not one
// identifier. It errs on the side of a credential, only inspects the value in
// memory and returns a verdict; it never keeps or returns any of it.
func CredentialValue(value []byte) bool {
	s := strings.TrimSpace(string(value))
	scheme := strings.Index(s, "://")
	if scheme >= 0 {
		if strings.ContainsAny(s, "\r\n") {
			return true
		}
		// User info: a ':' before the last '@' of what follows the scheme,
		// read from the text itself so a password url.Parse rejects ('#',
		// '/', '?', a bad '%') or an opaque URL is still seen.
		rest := s[scheme+3:]
		if at := strings.LastIndexByte(rest, '@'); at >= 0 && strings.Contains(rest[:at], ":") {
			return true
		}
	}
	// A DSN without a scheme (user:password@tcp(host)/db): one word, a ':'
	// before its last '@', and no space.
	if scheme < 0 && !strings.ContainsAny(s, " \t\r\n") {
		if at := strings.LastIndexByte(s, '@'); at > 0 && strings.Contains(s[:at], ":") {
			return true
		}
	}
	for _, m := range paramName.FindAllStringSubmatch(s, -1) {
		name := m[1]
		if u, err := url.QueryUnescape(name); err == nil {
			name = u
		}
		name = strings.ToLower(name)
		for _, p := range credentialParams {
			if strings.Contains(name, p) {
				return true
			}
		}
	}
	return false
}

// IdentifierLike reports whether an entry of kind secret looks like an
// identifier that is not secret, from its name and the length of its value:
// the name is not a credential name (CredentialName), and its last `_` token
// is one of identifierWords or the value is shorter than 8 bytes (ShortLen).
// Use IdentifierValue where the value itself is at hand.
func IdentifierLike(name string, valueLen int) bool {
	if CredentialName(name) {
		return false
	}
	return valueLen < ShortLen || IdentifierName(name)
}

// IdentifierValue is IdentifierLike with the value at hand: it is also false
// when the value carries a credential (CredentialValue). The value is only
// inspected in memory.
func IdentifierValue(name string, value []byte) bool {
	return IdentifierLike(name, len(value)) && !CredentialValue(value)
}

// IdentifierName is the name half of IdentifierLike: the last `_` token of
// name is one of identifierWords and no token is a credential word. It needs
// no value, so it can choose the kind of an entry that does not exist yet.
func IdentifierName(name string) bool {
	if CredentialName(name) {
		return false
	}
	last := name
	if i := strings.LastIndexByte(name, '_'); i >= 0 {
		last = name[i+1:]
	}
	return identifierWords[last]
}
