package vercmp

import (
	"cmp"
	"regexp"
	"strings"

	"provaset/internal/model"
)

var (
	formRE = regexp.MustCompile(`[0-9]+|[A-Za-z]+|[^0-9A-Za-z]+`)
	// patchRE matches a hotfix, a patch or a service release that a maker writes behind the version:
	// "10.2.10-h9" of PAN-OS, "9.0.0-P41" of Zimbra, "21.2R3-S6" of Junos.
	patchRE = regexp.MustCompile(`^(.+?)-(?:h|P|S|HF|SP)([0-9]{1,6})$`)
)

// Plain compares two versions of a program or a system whose scheme the caller does not know,
// because it stands in a rows file. Two versions that are written in the same way, with the same
// letters and signs at the same places, have the order of their numbers in every scheme that the
// rows use, and so has a patch behind them: 10.2.10 stands before 10.2.10-h9 and that before
// 10.2.12. ok is false for every other pair: "17.9.4a" and "17.9.5" need their scheme.
func Plain(a, b string) (c int, ok bool) {
	x, p := patchOf(a)
	y, q := patchOf(b)
	c, ok = sameForm(formRE.FindAllString(x, -1), formRE.FindAllString(y, -1))
	if ok && c == 0 {
		c = number("0"+p, "0"+q)
	}
	return c, ok
}

func patchOf(v string) (version, patch string) {
	if m := patchRE.FindStringSubmatch(v); m != nil {
		return m[1], m[2]
	}
	return v, ""
}

func isNumber(s string) bool { return s != "" && s[0] >= '0' && s[0] <= '9' }

func number(a, b string) int {
	a, b = strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0")
	return cmp.Or(cmp.Compare(len(a), len(b)), strings.Compare(a, b))
}

// sameForm compares the parts of two versions. A longer one has only numbers more: 8.5.1 is
// behind 8.5.
func sameForm(a, b []string) (c int, ok bool) {
	if len(a) == 0 || len(b) == 0 || len(a) > 24 || len(b) > 24 || !isNumber(a[0]) || !isNumber(b[0]) {
		return 0, false
	}
	for i := range max(len(a), len(b)) {
		switch {
		case i >= len(a) || i >= len(b):
			more, side := a, 1
			if i >= len(a) {
				more, side = b, -1
			}
			if s := more[i]; !isNumber(s) && s != "." && s != "-" || i == len(more)-1 && !isNumber(s) {
				return 0, false
			}
			if c == 0 && isNumber(more[i]) && number(more[i], "") > 0 {
				c = side
			}
		case isNumber(a[i]) && isNumber(b[i]):
			if c == 0 {
				c = number(a[i], b[i])
			}
		case a[i] != b[i]:
			return 0, false
		}
	}
	return c, true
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
