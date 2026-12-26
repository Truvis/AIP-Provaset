package collect

import (
	"context"
	"regexp"
	"slices"
	"strings"
)

// snapDir has one file for each version of a snap that is installed, such as
// firefox_5091.snap.
const snapDir = "/var/lib/snapd/snaps"

// maxSnaps is the most snaps that are named.
const maxSnaps = 200

// runtimeSnap matches the snaps that other snaps need, and lxd, which every server
// with Ubuntu 22.04 comes with (docs/LIMITS.md 7.4).
var runtimeSnap = regexp.MustCompile(`^(snapd|bare|lxd|core[0-9]*|gnome-[0-9].*|gtk-common-themes|gtk2-common-themes|kf[0-9].*|kde-frameworks.*|mesa-.*|snapd-desktop-integration|snap-store|ubuntu-frame.*|cups)$`)

// snaps lists the programs that are installed as snaps. No row of any distribution is
// about them, and Firefox comes to Ubuntu in no other way.
func (c *collector) snaps(ctx context.Context) []string {
	entries, err := c.readDir(ctx, snapDir)
	if err != nil {
		return nil // no snapd, which is the usual case
	}
	var out []string
	for _, e := range entries {
		name, _, _ := strings.Cut(strings.TrimSuffix(e.Name, ".snap"), "_")
		if !e.IsDir && strings.HasSuffix(e.Name, ".snap") && validPkgToken(name) && !runtimeSnap.MatchString(name) && !slices.Contains(out, name) && len(out) < maxSnaps {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}
