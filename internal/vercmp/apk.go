package vercmp

import (
	"errors"
	"fmt"
	"strings"
)

// Alpine versions, after apk-package(5), field "version":
//
//		number{.number}...{letter}{_suffix{number}}...{~hash}{-r#}
//
//	  - One or more numeric components separated by dots.
//	  - An optional single lower-case letter after the last number.
//	  - Any number of _suffix components, each with an optional number. The
//	    suffixes, in sorting order: alpha, beta, pre, rc, (no suffix), cvs,
//	    svn, git, hg, p. The first four are pre-releases and sort before the
//	    version without a suffix. The others sort after it.
//	  - An optional ~hash of lower-case hexadecimal digits.
//	  - An optional build revision -r followed by digits.
//
// Anything else is an error, including upper-case letters, an unknown
// suffix, a second letter, an empty component and a revision without a
// number.
//
// Comparison walks the two versions component by component. The behaviour
// below was checked against apk-tools 3.0.15 ("apk version -t") on the
// cases in the test file and on generated pairs.
//
//   - First numeric component: compared as an integer.
//   - Later numeric components: compared as integers, unless one of the two
//     starts with "0". Then they are compared as strings, so 1.01 is older
//     than 1.1 and 1.0 is older than 1.00.
//   - Letters by ASCII value. Suffixes by the order above. Suffix numbers
//     and revisions as integers. Hashes as strings.
//   - When the two versions have different kinds of component at the same
//     position, a pre-release suffix makes its side older. Otherwise the
//     kinds rank, newest first: number, letter, suffix, suffix number,
//     hash, revision, end of version. So 1.0 is older than 1.0-r0, which is
//     older than 1.0_p1, which is older than 1.0a, which is older than
//     1.0.1.
//
// apk-tools 2.14 (Alpine 3.22 and earlier) differs in two ways. It has no
// ~hash. And where two later numeric components both start with "0" it
// counts the zeros instead of comparing strings, so it orders 1.00 before
// 1.0. Versions found in Alpine repositories do not depend on either point.
type apkKind int

// Component kinds. The numeric value is the rank used when two versions
// have different kinds at the same position: a higher kind is newer.
const (
	apkEnd apkKind = iota
	apkRevision
	apkHash
	apkSuffixNumber
	apkSuffix
	apkLetter
	apkNumber
)

type apkToken struct {
	kind apkKind
	text string // digits, the letter or the hash
	rank int    // suffix order: negative for a pre-release
}

type apkVersion []apkToken

// apkSuffixes lists the suffix names with their rank. "pre" stands before
// "p" so that the longer name is matched first.
var apkSuffixes = []struct {
	name string
	rank int
}{
	{"alpha", -4}, {"beta", -3}, {"pre", -2}, {"rc", -1},
	{"cvs", 1}, {"svn", 2}, {"git", 3}, {"hg", 4}, {"p", 5},
}

func parseAPK(v string) (apkVersion, error) {
	if v == "" {
		return nil, errors.New("version is empty")
	}
	var out apkVersion
	s := v

	n := digitPrefix(s)
	if n == 0 {
		return nil, errors.New("version does not start with a digit")
	}
	out = append(out, apkToken{kind: apkNumber, text: s[:n]})
	s = s[n:]
	for strings.HasPrefix(s, ".") {
		s = s[1:]
		n = digitPrefix(s)
		if n == 0 {
			return nil, errors.New("empty numeric component")
		}
		out = append(out, apkToken{kind: apkNumber, text: s[:n]})
		s = s[n:]
	}

	if s != "" && isLower(s[0]) {
		out = append(out, apkToken{kind: apkLetter, text: s[:1]})
		s = s[1:]
	}

	for strings.HasPrefix(s, "_") {
		s = s[1:]
		found := false
		for _, suffix := range apkSuffixes {
			if strings.HasPrefix(s, suffix.name) {
				out = append(out, apkToken{kind: apkSuffix, text: suffix.name, rank: suffix.rank})
				s = s[len(suffix.name):]
				found = true
				break
			}
		}
		if !found {
			return nil, errors.New("unknown suffix")
		}
		if n = digitPrefix(s); n > 0 {
			out = append(out, apkToken{kind: apkSuffixNumber, text: s[:n]})
			s = s[n:]
		}
	}

	if strings.HasPrefix(s, "~") {
		s = s[1:]
		n = 0
		for n < len(s) && (isDigit(s[n]) || (s[n] >= 'a' && s[n] <= 'f')) {
			n++
		}
		if n == 0 {
			return nil, errors.New("empty hash")
		}
		out = append(out, apkToken{kind: apkHash, text: s[:n]})
		s = s[n:]
	}

	if strings.HasPrefix(s, "-r") {
		s = s[2:]
		n = digitPrefix(s)
		if n == 0 {
			return nil, errors.New("revision has no number")
		}
		out = append(out, apkToken{kind: apkRevision, text: s[:n]})
		s = s[n:]
	}

	if s != "" {
		return nil, fmt.Errorf("unexpected text %q", s)
	}
	return out, nil
}

func compareAPK(a, b apkVersion) int {
	for i := 0; ; i++ {
		ta, tb := a.token(i), b.token(i)
		if ta.kind != tb.kind {
			// A pre-release suffix is older than whatever the other
			// version has here, the end of the version included.
			if ta.kind == apkSuffix && ta.rank < 0 {
				return -1
			}
			if tb.kind == apkSuffix && tb.rank < 0 {
				return 1
			}
			return sign(int(ta.kind) - int(tb.kind))
		}
		var c int
		switch ta.kind {
		case apkEnd:
			return 0
		case apkNumber:
			if i > 0 && (ta.text[0] == '0' || tb.text[0] == '0') {
				c = strings.Compare(ta.text, tb.text)
			} else {
				c = cmpDigits(ta.text, tb.text)
			}
		case apkSuffix:
			c = sign(ta.rank - tb.rank)
		case apkSuffixNumber, apkRevision:
			c = cmpDigits(ta.text, tb.text)
		default: // letter, hash
			c = strings.Compare(ta.text, tb.text)
		}
		if c != 0 {
			return c
		}
	}
}

// token returns component i, or an end marker past the last one.
func (v apkVersion) token(i int) apkToken {
	if i < len(v) {
		return v[i]
	}
	return apkToken{kind: apkEnd}
}
