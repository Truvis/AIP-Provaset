// Package vercmp compares versions in the native format of each ecosystem.
//
// Schemes:
//
//	deb      Debian policy ordering (Debian Policy Manual 5.6.12):
//	         [epoch:]upstream_version[-debian_revision]. "~" sorts before
//	         everything, including the end of a part. See deb.go.
//	rpm      rpm ordering (rpm-version(7)): [epoch:]version[-release], with
//	         "~" for pre-releases and "^" for post-release snapshots. See
//	         rpm.go.
//	apk      Alpine apk-tools ordering (apk-package(5)): numeric components,
//	         an optional letter, _suffix components, an optional ~hash and
//	         the -rN revision. See apk.go.
//	generic  dotted numeric versions as products report them ("1.20.1",
//	         "9.6p1"), used for product rows and probes. See generic.go for
//	         the exact rule.
//
// All four comparators are written here from the published format
// descriptions. The provisioned libraries (go-deb-version, go-rpm-version,
// go-apk-version) are used by the tests as a second opinion only, because
// each of them accepts input that it then compares wrongly: the deb library
// overflows on long digit runs, the rpm library turns an unparseable epoch
// into 0, and the apk library follows apk-tools 2 where the current format
// description and apk-tools 3 differ. The test file lists the cases.
//
// Every comparator validates both inputs first. A string that does not fit
// the scheme's format is an error wrapping ErrInvalidVersion. Compare never
// guesses: callers treat an error as "cannot decide", never as "not
// affected".
//
// This package depends on nothing else in provaset apart from model, and only
// for the scheme names and the CompareFunc type.
package vercmp

import (
	"errors"
	"fmt"
	"strings"

	"provaset/internal/model"
)

// ErrUnknownScheme is returned, wrapped, when the scheme is not one of deb,
// rpm, apk or generic.
var ErrUnknownScheme = errors.New("unknown version scheme")

// ErrInvalidVersion is returned, wrapped, when a version cannot be parsed
// under the scheme. A caller must treat this as "cannot decide", never as
// "not affected".
var ErrInvalidVersion = errors.New("invalid version")

// MaxVersionLen is the longest version string Compare accepts, in bytes.
// Longer input is an ErrInvalidVersion.
const MaxVersionLen = 256

// Compare is a model.CompareFunc.
var _ model.CompareFunc = Compare

// Schemes returns the schemes Compare accepts.
func Schemes() []string {
	return []string{model.SchemeDeb, model.SchemeRPM, model.SchemeAPK, model.SchemeGeneric}
}

// Compare compares versions a and b under scheme and returns -1 when a is
// older than b, 0 when they are equal and 1 when a is newer.
//
// It returns an error wrapping ErrUnknownScheme for an unknown scheme and an
// error wrapping ErrInvalidVersion when a or b cannot be parsed. It never
// guesses: an unparseable version is an error, not a comparison result.
func Compare(scheme, a, b string) (int, error) {
	switch scheme {
	case model.SchemeDeb:
		return compareWith(scheme, a, b, parseDeb, compareDeb)
	case model.SchemeRPM:
		return compareWith(scheme, a, b, parseRPM, compareRPM)
	case model.SchemeAPK:
		return compareWith(scheme, a, b, parseAPK, compareAPK)
	case model.SchemeGeneric:
		return compareWith(scheme, a, b, parseGeneric, compareGeneric)
	}
	return 0, fmt.Errorf("vercmp.Compare: %w %q", ErrUnknownScheme, scheme)
}

// compareWith parses both versions and compares them. The parse step is
// where every format error is found, so the compare step cannot fail.
func compareWith[T any](scheme, a, b string, parse func(string) (T, error), cmp func(T, T) int) (int, error) {
	va, err := parseChecked(scheme, a, parse)
	if err != nil {
		return 0, err
	}
	vb, err := parseChecked(scheme, b, parse)
	if err != nil {
		return 0, err
	}
	return sign(cmp(va, vb)), nil
}

func parseChecked[T any](scheme, v string, parse func(string) (T, error)) (T, error) {
	var zero T
	if len(v) > MaxVersionLen {
		return zero, fmt.Errorf("vercmp: %w: %s version is longer than %d bytes", ErrInvalidVersion, scheme, MaxVersionLen)
	}
	parsed, err := parse(v)
	if err != nil {
		return zero, fmt.Errorf("vercmp: %w: %s version %q: %s", ErrInvalidVersion, scheme, v, err.Error())
	}
	return parsed, nil
}

func sign(n int) int {
	switch {
	case n < 0:
		return -1
	case n > 0:
		return 1
	}
	return 0
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func isLower(c byte) bool { return c >= 'a' && c <= 'z' }

func isAlpha(c byte) bool { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') }

func isAlnum(c byte) bool { return isDigit(c) || isAlpha(c) }

// allDigits reports whether s is a non-empty string of ASCII digits.
func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isDigit(s[i]) {
			return false
		}
	}
	return true
}

// digitPrefix returns the length of the leading run of ASCII digits in s.
func digitPrefix(s string) int {
	i := 0
	for i < len(s) && isDigit(s[i]) {
		i++
	}
	return i
}

// cmpDigits compares two strings of ASCII digits as non-negative integers of
// any length, so a 30 digit date stamp cannot overflow. Leading zeros are
// ignored and the empty string counts as zero.
func cmpDigits(a, b string) int {
	a = strings.TrimLeft(a, "0")
	b = strings.TrimLeft(b, "0")
	if len(a) != len(b) {
		if len(a) < len(b) {
			return -1
		}
		return 1
	}
	return strings.Compare(a, b)
}
