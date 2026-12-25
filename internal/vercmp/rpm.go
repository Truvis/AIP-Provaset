package vercmp

import (
	"errors"
	"regexp"
	"strconv"
	"strings"
)

// rpm versions, after rpm-version(7).
//
// Format: [epoch:]version[-release]
//
//   - The epoch is the text before the first colon. It must be a non-empty
//     string of digits. A missing epoch is 0.
//   - version and release are separated by a hyphen. Neither may contain
//     one, so more than one hyphen is an error, and so is a hyphen with
//     nothing after it.
//   - version and release consist of ASCII letters and digits, the
//     separators ". _ +" and the operators "~" and "^". Anything else is an
//     error. (rpm itself skips unknown characters, which makes "1.1.α"
//     equal to "1.1.β". This parser refuses to compare such strings.)
//
// Comparison: epoch numerically, then version, then release. A label
// without a release is older than the same label with one ("1.0" is older
// than "1.0-1"), as the man page states: an EVR with more components is
// newer.
//
// version and release are compared a segment at a time:
//
//   - Runs of letters and runs of digits are segments. Separators only
//     split segments. They are never compared, so "1.0", "1+0" and "1_0"
//     are equal.
//   - "~" sorts older than anything, including the end of the string:
//     "1.0~rc1" is older than "1.0".
//   - "^" sorts newer than the end of the string and older than any further
//     segment: "1.0" is older than "1.0^git1", which is older than "1.0.1".
//   - A numeric segment is newer than an alphabetic one. Numeric segments
//     are compared as integers of any length, alphabetic ones by byte value.
//   - When all compared segments are equal, the string with segments left
//     over is newer.
type rpmVersion struct {
	epoch      string // digits, "" when absent
	version    string
	release    string
	hasRelease bool
}

func parseRPM(v string) (rpmVersion, error) {
	var out rpmVersion
	if v == "" {
		return out, errors.New("version is empty")
	}
	rest := v
	if i := strings.IndexByte(v, ':'); i >= 0 {
		out.epoch, rest = v[:i], v[i+1:]
		if out.epoch == "" {
			return out, errors.New("epoch is empty")
		}
		if !allDigits(out.epoch) {
			return out, errors.New("epoch is not a number")
		}
	}
	out.version = rest
	if i := strings.IndexByte(rest, '-'); i >= 0 {
		out.version, out.release = rest[:i], rest[i+1:]
		out.hasRelease = true
		if out.release == "" {
			return out, errors.New("release is empty")
		}
		if strings.IndexByte(out.release, '-') >= 0 {
			return out, errors.New("more than one hyphen")
		}
	}
	if out.version == "" {
		return out, errors.New("version part is empty")
	}
	if !validRPMPart(out.version) {
		return out, errors.New("invalid character in the version part")
	}
	if !validRPMPart(out.release) {
		return out, errors.New("invalid character in the release")
	}
	return out, nil
}

func validRPMPart(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !isAlnum(c) && c != '.' && c != '_' && c != '+' && c != '~' && c != '^' {
			return false
		}
	}
	return true
}

func compareRPM(a, b rpmVersion) int {
	if c := cmpDigits(a.epoch, b.epoch); c != 0 {
		return c
	}
	if c := compareRPMPart(a.version, b.version); c != 0 {
		return c
	}
	switch {
	case a.hasRelease && b.hasRelease:
		return compareRPMPart(a.release, b.release)
	case a.hasRelease:
		return 1
	case b.hasRelease:
		return -1
	}
	return 0
}

// compareRPMPart compares two version strings or two release strings.
func compareRPMPart(a, b string) int {
	for {
		a, b = skipRPMSeparators(a), skipRPMSeparators(b)

		// "~" sorts before everything, the end of the string included.
		aTilde := strings.HasPrefix(a, "~")
		bTilde := strings.HasPrefix(b, "~")
		if aTilde || bTilde {
			if !aTilde {
				return 1
			}
			if !bTilde {
				return -1
			}
			a, b = a[1:], b[1:]
			continue
		}

		// "^" sorts after the end of the string and before anything else.
		aCaret := strings.HasPrefix(a, "^")
		bCaret := strings.HasPrefix(b, "^")
		if aCaret || bCaret {
			switch {
			case a == "": // b continues with a caret
				return -1
			case b == "":
				return 1
			case !aCaret: // a continues with a real segment
				return 1
			case !bCaret:
				return -1
			}
			a, b = a[1:], b[1:]
			continue
		}

		if a == "" || b == "" {
			break
		}

		// Both start with a letter or a digit. The kind of a's segment
		// decides how both are read.
		var an, bn int
		numeric := isDigit(a[0])
		if numeric {
			an, bn = digitPrefix(a), digitPrefix(b)
		} else {
			an, bn = alphaPrefix(a), alphaPrefix(b)
		}
		if bn == 0 {
			// Different kinds: a numeric segment is newer than an
			// alphabetic one.
			if numeric {
				return 1
			}
			return -1
		}
		var c int
		if numeric {
			c = cmpDigits(a[:an], b[:bn])
		} else {
			c = strings.Compare(a[:an], b[:bn])
		}
		if c != 0 {
			return c
		}
		a, b = a[an:], b[bn:]
	}
	switch {
	case a == "" && b == "":
		return 0
	case a == "":
		return -1
	}
	return 1
}

// skipRPMSeparators drops leading characters that only separate segments.
func skipRPMSeparators(s string) string {
	i := 0
	for i < len(s) && !isAlnum(s[i]) && s[i] != '~' && s[i] != '^' {
		i++
	}
	return s[i:]
}

// alphaPrefix returns the length of the leading run of ASCII letters in s.
func alphaPrefix(s string) int {
	i := 0
	for i < len(s) && isAlpha(s[i]) {
		i++
	}
	return i
}

// elTag matches the part of an rpm release that names the minor release of
// Enterprise Linux it was built for: el9_4 in 38.el9_4.1, el8.10.0 in
// 1.module+el8.10.0+22195+c221878e. A build from the start of a minor release
// has none.
var elTag = regexp.MustCompile(`\.(?:module\+)?el([0-9]{1,3})[_.]([0-9]{1,3})(?:[^0-9]|$)`)

// LaterMinor reports whether an rpm was built for a later minor release of
// Enterprise Linux than release, for example 8.7p1-43.el9_5 on "9.4". It is
// false when the version does not tell and when release has no minor part.
func LaterMinor(release, version string) bool {
	major, minor, ok := strings.Cut(release, ".")
	m := elTag.FindStringSubmatch(version)
	if !ok || m == nil || m[1] != major {
		return false
	}
	want, err := strconv.Atoi(minor)
	if err != nil {
		return false
	}
	have, err := strconv.Atoi(m[2])
	return err == nil && have > want
}
