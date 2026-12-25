package eval

import (
	"fmt"
	"path"
	"slices"
	"strings"

	"provaset/internal/model"
)

// A package that has the fix says what the next start of its program is. This
// file looks at the programs that are in use: a process from before the update
// still has the old code, and a build that no package installed is none of the
// distribution's business.

// watched returns the programs whose instances a detection asks for. Their
// packages are the ones that its rows are about.
func watched(det *model.Detection) []string {
	var out []string
	for _, r := range det.Requires {
		if r.Fact == model.FactInstances && !slices.Contains(out, r.Name) {
			out = append(out, r.Name)
		}
	}
	return out
}

// runsOther returns why "not affected" by the version of a package does not hold
// for what is in use, "" when nothing speaks against it.
func (a *applicability) runsOther(d rowDecision, programs []string) string {
	if d.state != model.ApplicabilityNotAffected || d.row == nil || d.product != "" || d.row.Status == model.StatusNotAffected {
		return ""
	}
	if d.row.Introduced != "" {
		if c, err := a.compare(d.row.Ecosystem.Scheme(), d.installed, d.row.Introduced); err == nil && c < 0 {
			return "" // an older process has an even older version
		}
	}
	for _, name := range programs {
		for _, i := range a.facts.Instances[name] {
			inUse := i.Running != nil && *i.Running
			who := name
			if i.Name != "" && i.Name != name {
				who += " (" + i.Name + ")"
			}
			switch {
			case inUse && i.Replaced != nil && *i.Replaced:
				return fmt.Sprintf("%s has the fix on disk, and %s still runs from a program file of before the update: it has to be restarted", d.pkg+" "+d.installed, who)
			case (inUse || i.Enabled != nil && *i.Enabled) && i.Exe != "" && !packaged(i.Exe):
				return fmt.Sprintf("another build of %s is in use, %s, and the version of the package %s says nothing about it", who, i.Exe, d.pkg)
			}
		}
	}
	return ""
}

// packaged reports whether a program file stands where the packages of a
// distribution put theirs.
func packaged(exe string) bool {
	dir := path.Dir(exe)
	return slices.Contains([]string{"/bin", "/sbin", "/usr/bin", "/usr/sbin"}, dir) ||
		slices.ContainsFunc([]string{"/usr/lib", "/lib", "/usr/libexec", "/usr/share"}, func(top string) bool {
			return strings.HasPrefix(dir+"/", top) && !strings.HasPrefix(dir, "/usr/local")
		})
}
