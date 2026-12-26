package vercmp

import (
	"regexp"
	"strings"

	"provaset/internal/model"
)

// plainRE matches numbers and dots, and the patch that Zimbra writes behind them.
var plainRE = regexp.MustCompile(`^[0-9]{1,9}(\.[0-9]{1,9}){0,9}(-P[0-9]{1,3})?$`)

// Plain compares two versions of a program or a system whose scheme the caller does not
// know, because it stands in a rows file. Numbers and dots have one order in all of them, and
// so has a patch behind them: 9.0.0-P7 stands before 9.0.0-P41. ok is false for every other
// form: "17.9.4a" and "15.2(7)E3" need their scheme.
func Plain(a, b string) (c int, ok bool) {
	if !plainRE.MatchString(a) || !plainRE.MatchString(b) {
		return 0, false
	}
	x, p, _ := strings.Cut(a, "-P")
	y, q, _ := strings.Cut(b, "-P")
	c, err := Compare(model.SchemeGeneric, x, y)
	if err == nil && c == 0 {
		c, err = Compare(model.SchemeGeneric, "0"+p, "0"+q)
	}
	return c, err == nil
}

// OfUpdates is Compare for the fixed versions of findings. A finding about a program outside
// of packages, a library or a device has no scheme: Plain compares it where it can.
func OfUpdates(scheme, a, b string) (int, error) {
	if c, ok := Plain(a, b); ok && scheme == "" {
		return c, nil
	}
	return Compare(scheme, a, b)
}

var _ model.CompareFunc = OfUpdates
