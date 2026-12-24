// Package vercmp compares versions in the native format of each ecosystem.
//
// Schemes:
//
//	deb      Debian policy ordering: epoch, upstream version, revision, "~"
//	         sorts before everything including the end of the string.
//	rpm      rpmvercmp over epoch:version-release, with "~" (pre-release)
//	         and "^" (post-release snapshot).
//	apk      Alpine apk-tools ordering: numeric components, an optional
//	         letter, suffixes (_alpha, _beta, _pre, _rc, _cvs, _svn, _git,
//	         _hg, _p) and the -rN revision.
//	generic  dotted numeric versions as reported by products ("1.20.1",
//	         "9.6p1"), used for product rows and probes.
//
// The quality bar in docs/SPEC.md section 10 asks for tests with published
// edge cases: epochs, tildes, carets, letters versus digits and a missing
// revision.
//
// This package depends on nothing else in vscan apart from model, and only
// for the scheme names and the CompareFunc type.
package vercmp

import (
	"errors"
	"fmt"

	"vscan/internal/model"
)

// ErrUnknownScheme is returned, wrapped, when the scheme is not one of deb,
// rpm, apk or generic.
var ErrUnknownScheme = errors.New("unknown version scheme")

// ErrInvalidVersion is returned, wrapped, when a version cannot be parsed
// under the scheme. A caller must treat this as "cannot decide", never as
// "not affected".
var ErrInvalidVersion = errors.New("invalid version")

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
	case model.SchemeDeb, model.SchemeRPM, model.SchemeAPK, model.SchemeGeneric:
		return 0, fmt.Errorf("vercmp.Compare(%s): %w", scheme, model.ErrNotImplemented)
	}
	return 0, fmt.Errorf("vercmp.Compare: %w %q", ErrUnknownScheme, scheme)
}
