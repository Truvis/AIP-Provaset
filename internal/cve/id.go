// Package cve holds a CVE id in eight bytes, for the packages that keep millions of
// them (rows) and those that decide about one system or program (windows, makers).
package cve

import (
	"errors"
	"strconv"
	"strings"
)

// ID is a CVE id in eight bytes: the year in the upper bits, the number in
// the lower 40. Two million rows fit into 16 MB that way.
type ID uint64

const idNumberBits = 40

// ErrID is returned for any text that is no id without CVE-.
var ErrID = errors.New("not a CVE id of the form YYYY-NNNN")

// Parse reads "2023-5363": four digits, a dash and four to twelve digits.
// A number of more than four digits has no leading zero, so that every id has
// one spelling.
func Parse(s []byte) (ID, error) {
	if len(s) < 9 || len(s) > 17 || s[4] != '-' || len(s) > 9 && s[5] == '0' {
		return 0, ErrID
	}
	var year, number uint64
	for i, c := range s {
		switch {
		case i == 4:
		case c < '0' || c > '9':
			return 0, ErrID
		case i < 4:
			year = year*10 + uint64(c-'0')
		default:
			number = number*10 + uint64(c-'0')
		}
	}
	return ID(year<<idNumberBits | number), nil
}

// ParseCVE reads a full CVE id. ok is false for any other identifier.
func ParseCVE(s string) (id ID, ok bool) {
	short, found := strings.CutPrefix(s, "CVE-")
	if !found {
		return 0, false
	}
	id, err := Parse([]byte(short))
	return id, err == nil
}

// Short returns the id as it stands in a rows file, without CVE-.
func (id ID) Short() string { return id.String()[len("CVE-"):] }

// Year returns the year in the id, as four digits.
func (id ID) Year() string { return string(appendPadded(nil, uint64(id)>>idNumberBits)) }

// String returns the full CVE id.
func (id ID) String() string {
	b := make([]byte, 0, 21)
	b = append(b, "CVE-"...)
	b = appendPadded(b, uint64(id)>>idNumberBits)
	b = append(b, '-')
	return string(appendPadded(b, uint64(id)&(1<<idNumberBits-1)))
}

// appendPadded writes n with at least four digits.
func appendPadded(b []byte, n uint64) []byte {
	for limit := uint64(1000); limit > n && limit > 1; limit /= 10 {
		b = append(b, '0')
	}
	return strconv.AppendUint(b, n, 10)
}
