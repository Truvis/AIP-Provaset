package vercmp

import (
	"errors"
	"regexp"
	"strings"
)

// Debian versions, after the Debian Policy Manual section 5.6.12
// ("Version").
//
// Format: [epoch:]upstream_version[-debian_revision]
//
//   - The epoch is the text before the first colon. It must be a non-empty
//     string of digits. A missing epoch is 0.
//   - The string is broken at the last hyphen: what follows is the
//     debian_revision. A hyphen with nothing after it is an error. A missing
//     revision is equivalent to revision "0".
//   - upstream_version is mandatory. It may contain only A-Za-z0-9 and
//     ". + - ~", plus ":" when an epoch is present. debian_revision may
//     contain only A-Za-z0-9 and ". + ~".
//   - Policy says the upstream version "should" start with a digit. dpkg
//     only warns about that, so it is accepted here.
//
// Comparison: epochs numerically, then upstream_version, then
// debian_revision. The last two use the same algorithm, repeated until both
// strings are used up:
//
//  1. Take the leading run of non-digit characters of each string and
//     compare the two runs character by character. Letters sort before
//     non-letters, "~" sorts before everything and the end of the run sorts
//     after "~" and before any other character.
//  2. Take the leading run of digits of each remainder and compare the two
//     runs as numbers. An empty run counts as zero.
//
// Unlike dpkg, which trims surrounding white space and only warns about a
// character outside the permitted set, this parser rejects both.
type debVersion struct {
	epoch    string // digits, "" when absent
	upstream string
	revision string // "" when absent
}

func parseDeb(v string) (debVersion, error) {
	var out debVersion
	if v == "" {
		return out, errors.New("version is empty")
	}
	rest := v
	hasEpoch := false
	if i := strings.IndexByte(v, ':'); i >= 0 {
		out.epoch, rest = v[:i], v[i+1:]
		hasEpoch = true
		if out.epoch == "" {
			return out, errors.New("epoch is empty")
		}
		if !allDigits(out.epoch) {
			return out, errors.New("epoch is not a number")
		}
		if rest == "" {
			return out, errors.New("nothing after the epoch")
		}
	}
	out.upstream = rest
	if i := strings.LastIndexByte(rest, '-'); i >= 0 {
		out.upstream, out.revision = rest[:i], rest[i+1:]
		if out.revision == "" {
			return out, errors.New("revision is empty")
		}
	}
	if out.upstream == "" {
		return out, errors.New("upstream version is empty")
	}
	for i := 0; i < len(out.upstream); i++ {
		c := out.upstream[i]
		switch {
		case isAlnum(c), c == '.', c == '+', c == '-', c == '~':
		case c == ':' && hasEpoch:
		default:
			return out, errors.New("invalid character in the upstream version")
		}
	}
	for i := 0; i < len(out.revision); i++ {
		c := out.revision[i]
		if !isAlnum(c) && c != '.' && c != '+' && c != '~' {
			return out, errors.New("invalid character in the revision")
		}
	}
	return out, nil
}

func compareDeb(a, b debVersion) int {
	if c := cmpDigits(a.epoch, b.epoch); c != 0 {
		return c
	}
	if c := compareDebPart(a.upstream, b.upstream); c != 0 {
		return c
	}
	return compareDebPart(a.revision, b.revision)
}

// compareDebPart compares two upstream versions or two revisions.
func compareDebPart(a, b string) int {
	for a != "" || b != "" {
		an, bn := nonDigitPrefix(a), nonDigitPrefix(b)
		if c := compareDebLexical(a[:an], b[:bn]); c != 0 {
			return c
		}
		a, b = a[an:], b[bn:]
		ad, bd := digitPrefix(a), digitPrefix(b)
		if c := cmpDigits(a[:ad], b[:bd]); c != 0 {
			return c
		}
		a, b = a[ad:], b[bd:]
	}
	return 0
}

// compareDebLexical compares two non-digit runs with the modified ASCII
// order of the policy.
func compareDebLexical(a, b string) int {
	for i := 0; i < len(a) || i < len(b); i++ {
		ao, bo := 0, 0 // the end of a run has weight 0
		if i < len(a) {
			ao = debWeight(a[i])
		}
		if i < len(b) {
			bo = debWeight(b[i])
		}
		if ao != bo {
			return sign(ao - bo)
		}
	}
	return 0
}

// debWeight orders one character of a non-digit run: "~" below the end of
// the run (0), letters by ASCII value, everything else above all letters.
func debWeight(c byte) int {
	switch {
	case c == '~':
		return -1
	case isAlpha(c):
		return int(c)
	}
	return int(c) + 256
}

// nonDigitPrefix returns the length of the leading run of non-digits in s.
func nonDigitPrefix(s string) int {
	i := 0
	for i < len(s) && !isDigit(s[i]) {
		i++
	}
	return i
}

// backport matches the end of a version from the backports archive of Debian,
// for example 254.16-1~bpo12+1.
var backport = regexp.MustCompile(`~bpo[0-9]+\+`)

// Backport reports whether a Debian version comes from the backports archive.
// Such a package is newer than the release and gets its fixes on a schedule of
// its own. It sorts above the fixed version of the release whether it has the
// fix or not, so no row of the release says anything about it.
func Backport(version string) bool { return backport.MatchString(version) }
