#!/bin/sh
# Install qbit-vault from a GitHub release (docs/INSTALL.md § One-line install).
#
#   curl -fsSL https://github.com/qbitdevz/qbit-vault/releases/latest/download/install.sh | sh
#
# Environment:
#   QBIT_VAULT_VERSION      tag to install (default: the newest release, pre-releases included)
#   QBIT_VAULT_RELEASES_API release list to pick the newest from (default: the GitHub releases API)
#   QBIT_VAULT_RELEASES_WEB web base used to find the latest release when that API answers 403 or 429, its
#                           rate limit (default: https://github.com, none when only the API is overridden)
#   QBIT_VAULT_INSTALL_DIR  target directory (default: where qbit-vault already is, else $HOME/.local/bin)
#   QBIT_VAULT_RELEASE_URL  base download URL (default: the GitHub releases of qbitdevz/qbit-vault)
#   QBIT_VAULT_NO_SYNC      set to 1 to skip `qbit-vault sync` after an upgrade
#
# It downloads one archive and checksums.txt, verifies the SHA-256 and, when
# minisign is installed, the Minisign signature of checksums.txt against the
# release key pinned below (docs/INSTALL.md § Verify a download), and copies
# the binary. An existing install is upgraded in place, and when the vault is
# already set up it runs `qbit-vault sync` so your agents use the new binary.
# It never asks for, reads or stores a secret, and it never runs
# `qbit-vault init`: that stays your explicit step.
set -eu

REPO="qbitdevz/qbit-vault"
RELEASE_URL="${QBIT_VAULT_RELEASE_URL:-https://github.com/$REPO/releases/download}"
INSTALL_DIR="${QBIT_VAULT_INSTALL_DIR:-}"
VERSION="${QBIT_VAULT_VERSION:-}"
VAULT_HOME="${QBIT_VAULT_HOME:-$HOME/.qbit-vault}"
# The web base of the fallback for a rate-limited API (S10 of
# odd/tasks/update-notice.md): QBIT_VAULT_RELEASES_WEB, else github.com, except
# when only the API is overridden (a mirror or a test server: the real GitHub
# is not the place to look then).
WEB="${QBIT_VAULT_RELEASES_WEB:-}"
if [ -z "$WEB" ] && [ -z "${QBIT_VAULT_RELEASES_API:-}" ]; then WEB="https://github.com"; fi
while [ "${WEB%/}" != "$WEB" ]; do WEB="${WEB%/}"; done

# The release public key (key id BAC5F0F9E8487D3C; the second line of
# defaults/release-key.pub, which a test keeps equal to this) and the first
# release whose checksums.txt is signed.
MINISIGN_KEY="RWQ8fUjo+fDFus9aUks/Mb2FoLMsdNDj4y2qOD2RI8jtgENzngsW82Mw"
FIRST_SIGNED="v1.4.0"

say() { printf 'qbit-vault install: %s\n' "$*"; }
die() { printf 'qbit-vault install: error: %s\n' "$*" >&2; exit 1; }

fetch() { # fetch URL FILE
	if command -v curl >/dev/null 2>&1; then
		curl -fsSL --proto '=https,file' --retry 2 -o "$2" "$1"
	elif command -v wget >/dev/null 2>&1; then
		wget -q -O "$2" "$1"
	else
		die "curl or wget is required"
	fi
}

# fetch_sig URL FILE: the download of checksums.txt.minisig. Returns 0 when it
# arrived, 3 when the release has no such file (404, or a missing file:// path)
# and 1 for any other failure, with a fixed short reason in SIG_WHY (never the
# URL).
SIG_WHY=""
fetch_sig() {
	SIG_WHY="request failed"
	if command -v curl >/dev/null 2>&1; then
		_code="$(curl -sSL --proto '=https,file' --retry 2 -o "$2" -w '%{http_code}' "$1" 2>/dev/null)" && _rc=0 || _rc=$?
		case "$_rc" in
			0) ;;
			37) rm -f "$2"; return 3 ;;
			28) rm -f "$2"; SIG_WHY="timed out"; return 1 ;;
			*) rm -f "$2"; return 1 ;;
		esac
		case "$_code" in
			200 | 000) return 0 ;;
			404) rm -f "$2"; return 3 ;;
			[0-9][0-9][0-9]) rm -f "$2"; SIG_WHY="server answered $_code"; return 1 ;;
		esac
		rm -f "$2"
		return 1
	elif command -v wget >/dev/null 2>&1; then
		_log="$(wget -S -q -O "$2" "$1" 2>&1)" && return 0
		rm -f "$2"
		_code="$(printf '%s
' "$_log" | awk '/^ *HTTP\//{ c = $2 } END { print c }')"
		case "$_code" in
			404) return 3 ;;
			[0-9][0-9][0-9]) SIG_WHY="server answered $_code" ;;
		esac
		return 1
	fi
	die "curl or wget is required"
}

# loopback_http URL: true for a plain http:// URL that names this machine (a
# test server), with no user info. Every other URL must be https (or file for
# the release list).
loopback_http() {
	case "$1" in
		http://127.0.0.1 | http://127.0.0.1[:/]* | http://localhost | http://localhost[:/]* | 'http://[::1]' | 'http://[::1]'[:/]*) ;;
		*) return 1 ;;
	esac
	_auth="${1#http://}"
	_auth="${_auth%%/*}"
	case "$_auth" in *@*) return 1 ;; esac
	return 0
}

# wget_url_ok URL [file]: the scheme rule curl gets from --proto, for wget,
# which has no such option: https, a loopback http:// (loopback_http), and
# file:// only when a second argument is given.
wget_url_ok() {
	case "$1" in
		https://*) return 0 ;;
		file://*) [ -n "${2:-}" ] && return 0 ;;
	esac
	loopback_http "$1" && return 0
	echo "qbit-vault install: refusing $1: only https:// (or http:// on this machine) is used" >&2
	return 1
}

# fetch_api URL FILE: the download of the release list. Returns 0 when it
# arrived, 1 otherwise, with the HTTP status in API_CODE when the server
# answered one. curl is told not to wait on a Retry-After longer than a few
# seconds: GitHub sends one with its rate limit.
API_CODE=""
fetch_api() {
	API_CODE=""
	if command -v curl >/dev/null 2>&1; then
		_proto='=https,file'
		if loopback_http "$1"; then _proto='=https,file,http'; fi
		_code="$(curl -sSL --proto "$_proto" --retry 2 --retry-max-time 10 -o "$2" -w '%{http_code}' "$1")" && _rc=0 || _rc=$?
		if [ "$_rc" -eq 0 ]; then
			case "$_code" in
				2[0-9][0-9] | 000) return 0 ;;
				[0-9][0-9][0-9]) API_CODE="$_code" ;;
			esac
		fi
		rm -f "$2"
		return 1
	elif command -v wget >/dev/null 2>&1; then
		wget_url_ok "$1" file || return 1
		_log="$(wget -S -q -O "$2" "$1" 2>&1)" && return 0
		rm -f "$2"
		API_CODE="$(printf '%s
' "$_log" | awk '/^ *HTTP\//{ c = $2 } END { print c }')"
		case "$API_CODE" in [0-9][0-9][0-9]) ;; *) API_CODE="" ;; esac
		return 1
	fi
	die "curl or wget is required"
}

# latest_via_web: S10. The API said its rate limit is used up, so ask
# $WEB/$REPO/releases/latest, WITHOUT following its redirect, and take the tag
# from the Location, which must be exactly $WEB/$REPO/releases/tag/vX.Y.Z (a
# stable tag): one Location, a 3xx answer, no other host, repository, scheme,
# path, query, fragment or pre-release. Sets VERSION and returns 0, or returns 1.
# The download and its SHA-256 and Minisign checks are the usual ones.
latest_via_web() {
	[ -n "$WEB" ] || return 1
	_url="$WEB/$REPO/releases/latest"
	_hdr="$tmp/latest.headers"
	if command -v curl >/dev/null 2>&1; then
		_proto='=https'
		if loopback_http "$_url"; then _proto='=https,http'; fi
		curl -sS --proto "$_proto" --max-redirs 0 --max-time 30 -o /dev/null -D "$_hdr" "$_url" >/dev/null 2>&1 || true
	elif command -v wget >/dev/null 2>&1; then
		wget_url_ok "$_url" || return 1
		wget -S -q --max-redirect=0 -O /dev/null "$_url" >"$_hdr" 2>&1 || true
	else
		return 1
	fi
	[ -s "$_hdr" ] || return 1
	_res="$(awk '
		{ sub(/\r$/, "") }
		/^[ \t]*HTTP\// { st = $2; n = 0; loc = ""; next }
		tolower($0) ~ /^[ \t]*location[ \t]*:/ { n++; v = $0; sub(/^[^:]*:[ \t]*/, "", v); sub(/[ \t]+$/, "", v); loc = v }
		END { if (st ~ /^3[0-9][0-9]$/ && n == 1) print "ok " loc; else print "no" }' "$_hdr")"
	case "$_res" in "ok "*) _loc="${_res#ok }" ;; *) return 1 ;; esac
	_prefix="$WEB/$REPO/releases/tag/"
	case "$_loc" in "$_prefix"?*) _tag="${_loc#"$_prefix"}" ;; *) return 1 ;; esac
	printf '%s\n' "$_tag" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+$' || return 1
	VERSION="$_tag"
	return 0
}

sha256() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$1" | cut -d' ' -f1
	elif command -v shasum >/dev/null 2>&1; then
		shasum -a 256 "$1" | cut -d' ' -f1
	else
		die "sha256sum or shasum is required to verify the download"
	fi
}

# signed_release VERSION: true when VERSION is at or above FIRST_SIGNED (a
# pre-release suffix is ignored). A version that does not parse counts as signed.
signed_release() {
	_v="${1#v}"
	_v="${_v%%[-+]*}"
	_f="${FIRST_SIGNED#v}"
	_ifs="$IFS"
	IFS=.
	# shellcheck disable=SC2086
	set -- $_v
	_a="${1:-}" _b="${2:-}" _c="${3:-}"
	# shellcheck disable=SC2086
	set -- $_f
	_x="${1:-}" _y="${2:-}" _z="${3:-}"
	IFS="$_ifs"
	for _n in "$_a" "$_b" "$_c"; do
		case "$_n" in '' | *[!0-9]*) return 0 ;; esac
	done
	[ "$_a" -gt "$_x" ] && return 0
	[ "$_a" -lt "$_x" ] && return 1
	[ "$_b" -gt "$_y" ] && return 0
	[ "$_b" -lt "$_y" ] && return 1
	[ "$_c" -ge "$_z" ]
}

case "$(uname -s)" in
	Linux) os=linux ;;
	Darwin) os=darwin ;;
	*) die "unsupported OS $(uname -s); on Windows use install.ps1" ;;
esac
case "$(uname -m)" in
	x86_64 | amd64) arch=amd64 ;;
	aarch64 | arm64) arch=arm64 ;;
	*) die "unsupported architecture $(uname -m)" ;;
esac

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT INT TERM

if [ -z "$VERSION" ]; then
	# releases/latest skips pre-releases, so list releases of any kind. The API
	# orders them by tag text (v0.1.0-beta.10 after v0.1.0-beta.9), so take the
	# newest publish date; a draft has none.
	if ! fetch_api "${QBIT_VAULT_RELEASES_API:-https://api.github.com/repos/$REPO/releases?per_page=100}" "$tmp/releases.json"; then
		case "$API_CODE" in
			403 | 429)
				# The API's rate limit (60 requests an hour per address, shared by
				# a WSL, an office or a CI runner): releases/latest on the web is not limited.
				if latest_via_web; then
					say "the GitHub releases API answered $API_CODE (its rate limit); the latest release is $VERSION"
				else
					die "GitHub's release API limit for this network is probably used up (it answered $API_CODE) and the latest release could not be found without it; set QBIT_VAULT_VERSION=vX.Y.Z (a tag from https://github.com/$REPO/releases) and run the installer again, or try again later"
				fi
				;;
			*) die "could not query the releases of $REPO; set QBIT_VAULT_VERSION=vX.Y.Z (a tag from https://github.com/$REPO/releases) and run the installer again" ;;
		esac
	fi
	# One field per line first, so minified JSON reads like the indented kind.
	[ -n "$VERSION" ] || VERSION="$(tr ',{}[]' '\n\n\n\n\n' <"$tmp/releases.json" | awk '
		/"tag_name"[[:space:]]*:/ { t = $0; sub(/.*"tag_name"[[:space:]]*:[[:space:]]*"/, "", t); sub(/".*/, "", t) }
		/"published_at"[[:space:]]*:[[:space:]]*"/ { p = $0; sub(/.*"published_at"[[:space:]]*:[[:space:]]*"/, "", p); sub(/".*/, "", p); if (p > best) { best = p; tag = t } }
		END { print tag }')"
	[ -n "$VERSION" ] || die "no release of $REPO found"
fi

archive="qbit-vault_${os}_${arch}.tar.gz"
say "installing qbit-vault $VERSION ($os/$arch)"
fetch "$RELEASE_URL/$VERSION/$archive" "$tmp/$archive" ||
	die "could not download $archive for $VERSION (a release being published uploads its files for a few minutes; try again)"
fetch "$RELEASE_URL/$VERSION/checksums.txt" "$tmp/checksums.txt" || die "could not download checksums.txt for $VERSION"

want="$(awk -v f="$archive" '$2 == f { print $1 }' "$tmp/checksums.txt")"
[ -n "$want" ] || die "$archive is not listed in checksums.txt"
got="$(sha256 "$tmp/$archive")"
[ "$want" = "$got" ] || die "checksum mismatch for $archive: nothing was installed"

# The signature of checksums.txt, before anything is extracted or written.
if command -v minisign >/dev/null 2>&1; then
	if fetch_sig "$RELEASE_URL/$VERSION/checksums.txt.minisig" "$tmp/checksums.txt.minisig"; then
		_sig=0
	else
		_sig=$?
	fi
	case "$_sig" in
		0)
			minisign -V -q -P "$MINISIGN_KEY" -m "$tmp/checksums.txt" -x "$tmp/checksums.txt.minisig" >/dev/null 2>&1 ||
				die "the signature of checksums.txt for $VERSION does not verify with the QBit Vault release key: nothing was installed"
			say "checksums.txt signature verified with minisign"
			;;
		3)
			if signed_release "$VERSION"; then
				die "the release $VERSION has no checksums.txt.minisig, so it is not signed with the QBit Vault release key: nothing was installed"
			fi
			say "$VERSION predates signed releases (first signed: $FIRST_SIGNED): checksums.txt was checked with SHA-256 only"
			;;
		*) die "could not download the signature of the release $VERSION: $SIG_WHY; nothing was installed" ;;
	esac
elif signed_release "$VERSION"; then
	printf '%s
' "minisign not found: checksums.txt was checked with SHA-256 only. Verify the signature with: minisign -V -P $MINISIGN_KEY -m checksums.txt -x checksums.txt.minisig"
else
	say "$VERSION predates signed releases (first signed: $FIRST_SIGNED): checksums.txt was checked with SHA-256 only"
fi

tar -xzf "$tmp/$archive" -C "$tmp" qbit-vault || die "the archive has no qbit-vault binary"

# An existing install is upgraded where it is, so its path (and every agent
# registration that holds it) stays the same.
previous="$(command -v qbit-vault 2>/dev/null || true)"
previous_version=""
if [ -n "$previous" ]; then
	previous_version="$("$previous" version 2>/dev/null | awk '{ print $2 }')" || previous_version=""
fi
if [ -z "$INSTALL_DIR" ]; then
	INSTALL_DIR="$HOME/.local/bin"
	if [ -n "$previous" ] && [ -w "$(dirname "$previous")" ]; then
		INSTALL_DIR="$(dirname "$previous")"
	fi
fi
if [ -n "$previous_version" ] && [ "$previous" = "$INSTALL_DIR/qbit-vault" ]; then
	if [ "$previous_version" = "$VERSION" ]; then
		say "qbit-vault $VERSION is already installed; reinstalling it"
	else
		say "upgrading qbit-vault $previous_version -> $VERSION"
	fi
fi
mkdir -p "$INSTALL_DIR"
# Copy beside the target then rename, so a running qbit-vault is never
# half-written and a failed copy (a full disk) leaves the old one in place.
if ! cp "$tmp/qbit-vault" "$INSTALL_DIR/.qbit-vault.new" || ! chmod 755 "$INSTALL_DIR/.qbit-vault.new"; then
	rm -f "$INSTALL_DIR/.qbit-vault.new"
	die "could not write $INSTALL_DIR/qbit-vault: the previous binary was kept"
fi
mv -f "$INSTALL_DIR/.qbit-vault.new" "$INSTALL_DIR/qbit-vault"
say "installed $INSTALL_DIR/qbit-vault"

case ":$PATH:" in
	*":$INSTALL_DIR:"*) ;;
	*) say "$INSTALL_DIR is not on your PATH; add it, for example: export PATH=\"$INSTALL_DIR:\$PATH\"" ;;
esac
active="$(command -v qbit-vault 2>/dev/null || true)"
if [ -n "$active" ] && [ "$active" != "$INSTALL_DIR/qbit-vault" ]; then
	say "another qbit-vault at $active comes first on your PATH; remove it so your shell runs the new one"
fi

# A Linux desktop (any desktop or compositor: GNOME, KDE, Hyprland, Sway...)
# without zenity or kdialog asks every question in the terminal, so an agent
# cannot ask in a dialog. Under WSL the dialogs are the Windows ones.
# The text is prompt.HelperHint (a Go test keeps them equal).
if [ "$os" = linux ] && [ -z "${QBIT_VAULT_PROMPT:-}" ] && [ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ] &&
	[ -z "${WSL_DISTRO_NAME:-}" ] && [ ! -e /proc/sys/fs/binfmt_misc/WSLInterop ]; then
	helper=
	for d in ${QBIT_VAULT_TEST_HELPER_DIRS:-/usr/bin /bin /usr/local/bin}; do
		if [ -x "$d/zenity" ] || [ -x "$d/kdialog" ]; then helper=1; fi
	done
	if [ -z "$helper" ]; then
		say "hint: no zenity or kdialog: questions fall back to the terminal, so an agent cannot ask you in a dialog; install zenity (Arch, Omarchy: sudo pacman -S zenity; Debian, Ubuntu: sudo apt install zenity; Fedora: sudo dnf install zenity)"
	fi
fi

if [ -f "$VAULT_HOME/state.json" ]; then
	# Already set up: re-apply the recorded agent registrations, so they point at
	# this binary. sync reads no secret and asks nothing.
	if [ "${QBIT_VAULT_NO_SYNC:-}" = 1 ]; then
		say "skipped 'qbit-vault sync' (QBIT_VAULT_NO_SYNC=1); run it yourself so your agents use this binary"
	elif "$INSTALL_DIR/qbit-vault" sync; then
		say "agent registrations are up to date; restart your agents to load the new version"
	else
		say "'qbit-vault sync' reported a problem (see above); run 'qbit-vault doctor', then restart your agents"
	fi
else
	say "next: run 'qbit-vault init'"
fi
