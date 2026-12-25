package vercmp

import (
	"errors"
	"strings"
)

// The generic scheme compares versions as products report them about
// themselves: "1.20.1" (nginx -v), "9.6p1" (sshd -V), "2.4.58" (httpd -v).
// Product rows and probes use it. It is a rule of this engine, not a copy of
// any package manager.
//
// Format:
//
//	version = number *( "." number ) [ tag [ number ] ]
//	number  = 1*DIGIT
//	tag     = 1*ALPHA
//
// Examples: "1.20.0", "9.2p1", "1.1.1w", "2.4.0rc2". The tag may only
// follow the last number. Anything else is an error: an empty string, a
// leading "v", a hyphen, an underscore, a plus sign, white space, an empty
// segment, a tag in the middle ("1a.2"). A pre-release written with a hyphen
// ("1.0.0-rc1") is therefore rejected rather than guessed at.
//
// Comparison:
//
//  1. The dotted numbers are compared from the left as integers of any
//     length. Leading zeros are ignored. A version with fewer numbers is
//     padded with zeros, so "1.20" equals "1.20.0".
//  2. If the numbers are equal the tags are compared, ignoring case:
//     - the pre-release tags dev, alpha, beta, pre and rc sort before a
//     version without a tag, in that order among themselves;
//     - a version without a tag sorts before every other tag;
//     - other tags ("p", "w", "fips") sort among themselves by ASCII order
//     of the lower-cased tag.
//  3. If the tags are equal the numbers after the tags are compared as
//     integers. A missing number counts as 0, so "9.2p" equals "9.2p0".
//
// So 2.4.0rc1 < 2.4.0 < 2.4.0p1 < 2.4.1, 9.2 < 9.2p1 < 9.2p2 < 9.2.1p1 < 9.3
// and 1.1.1 < 1.1.1a < 1.1.1w. Because the numbers are compared first, a
// tagged version is always older than the same version with one more
// non-zero number: 6.6p1 < 6.6.1p1.
type genericVersion struct {
	numbers []string // digit strings
	tag     string   // lower case, "" when absent
	suffix  string   // digits after the tag, "" when absent
}

// genericPreRelease ranks the tags that sort before an untagged version.
var genericPreRelease = map[string]int{"dev": 1, "alpha": 2, "beta": 3, "pre": 4, "rc": 5}

func parseGeneric(v string) (genericVersion, error) {
	var out genericVersion
	if v == "" {
		return out, errors.New("version is empty")
	}
	rest := v
	for {
		n := digitPrefix(rest)
		if n == 0 {
			if out.numbers == nil {
				return out, errors.New("version does not start with a digit")
			}
			return out, errors.New("empty segment")
		}
		out.numbers = append(out.numbers, rest[:n])
		rest = rest[n:]
		if !strings.HasPrefix(rest, ".") {
			break
		}
		rest = rest[1:]
	}
	t := alphaPrefix(rest)
	out.tag = strings.ToLower(rest[:t])
	rest = rest[t:]
	d := digitPrefix(rest)
	out.suffix = rest[:d]
	if rest[d:] != "" {
		return out, errors.New("unexpected text after the version")
	}
	return out, nil
}

func compareGeneric(a, b genericVersion) int {
	n := max(len(a.numbers), len(b.numbers))
	for i := 0; i < n; i++ {
		if c := cmpDigits(a.number(i), b.number(i)); c != 0 {
			return c
		}
	}
	if c := compareGenericTag(a.tag, b.tag); c != 0 {
		return c
	}
	return cmpDigits(a.suffix, b.suffix)
}

// number returns number i, or the padding "0" past the last one.
func (v genericVersion) number(i int) string {
	if i < len(v.numbers) {
		return v.numbers[i]
	}
	return "0"
}

// compareGenericTag orders two lower-cased tags: pre-release tags, then no
// tag, then every other tag.
func compareGenericTag(a, b string) int {
	ca, cb := genericTagClass(a), genericTagClass(b)
	if ca != cb {
		return sign(ca - cb)
	}
	if ca == 0 {
		return sign(genericPreRelease[a] - genericPreRelease[b])
	}
	return strings.Compare(a, b)
}

// genericTagClass returns 0 for a pre-release tag, 1 for no tag and 2 for
// any other tag.
func genericTagClass(tag string) int {
	switch {
	case tag == "":
		return 1
	case genericPreRelease[tag] > 0:
		return 0
	}
	return 2
}
