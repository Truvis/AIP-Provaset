// Package windows decides which flaws of Windows itself a machine has, from
// the build that it reports and from rows about Windows (docs/PLATFORMS.md
// sections 2.4 and 2.5, docs/research/platforms/windows.md section 4).
//
// It says less than a comparison of two numbers could, for four reasons:
//
//   - Windows 11 24H2 and Server 2025 have the same build line with other
//     numbers. The release is told apart before anything is compared.
//   - A machine that gets hotpatches has a lower number than the monthly update
//     with the same repairs, and some repairs are only in the monthly update. A
//     machine with an update outside of the cycle has such a number too, and
//     every repair. The kernel that was started tells them apart (weigh.go).
//   - A repaired file on the disk repairs nothing before the restart.
//   - Nobody has shown yet when Windows changes the number, before or after
//     the restart (test W5 in docs/WINDOWS_TESTING.md). Until then no answer is
//     "not affected".
package windows

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Build is a version of Windows: the build line and the number of the update,
// for example 10.0.20348 and 6016.
type Build struct {
	Line   [3]int
	Update int
}

// ErrNotComparable is returned for two builds of different lines. A caller
// must treat it as "cannot decide", never as "not affected".
var ErrNotComparable = errors.New("the builds belong to different lines of Windows")

const maxBuildLen = 32

// ParseBuild reads "10.0.20348.6016": four decimal numbers without leading
// zeros and nothing else.
func ParseBuild(s string) (Build, error) {
	parts := strings.Split(s, ".")
	if len(s) > maxBuildLen || len(parts) != 4 {
		return Build{}, fmt.Errorf("%.40q is no build of Windows: four numbers are expected", s)
	}
	var n [4]int
	for i, p := range parts {
		v, err := strconv.Atoi(p)
		if err != nil || v < 0 || v > 9_999_999 || strconv.Itoa(v) != p {
			return Build{}, fmt.Errorf("%.40q is no build of Windows: %.20q is not a plain number", s, p)
		}
		n[i] = v
	}
	return Build{Line: [3]int(n[:3]), Update: n[3]}, nil
}

func (b Build) String() string { return b.LineString() + "." + strconv.Itoa(b.Update) }

// LineString returns the first three numbers, "10.0.20348".
func (b Build) LineString() string { return fmt.Sprintf("%d.%d.%d", b.Line[0], b.Line[1], b.Line[2]) }

// Compare returns -1, 0 or 1, or ErrNotComparable for builds of two lines.
func Compare(a, b Build) (int, error) {
	if a.Line != b.Line {
		return 0, fmt.Errorf("%w: %s and %s", ErrNotComparable, a, b)
	}
	switch {
	case a.Update < b.Update:
		return -1, nil
	case a.Update > b.Update:
		return 1, nil
	}
	return 0, nil
}
