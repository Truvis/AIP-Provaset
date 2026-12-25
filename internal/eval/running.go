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

// programOf names the program that a product is known by.
var programOf = map[string]string{model.ProductOpenSSH: "sshd", model.ProductNginx: "nginx", model.ProductHTTPD: "httpd", model.ProductTomcat: "tomcat"}

// watched returns the programs that a detection asks for: their instances, their
// settings or their version. The packages of these are what its rows are about.
func watched(det *model.Detection) []string {
	var out []string
	for _, r := range det.Requires {
		name := ""
		switch r.Fact {
		case model.FactInstances:
			name = r.Name
		case model.FactProduct:
			name = programOf[r.Name]
		case model.FactSSHD, model.FactNginx, model.FactHTTPD:
			name = string(r.Fact) // the facts have the names of the programs
		}
		if name != "" && !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	return out
}

// Asks returns every fact that can matter for a detection on some target: what it
// requires, and what runs of the programs that it is about.
func Asks(det *model.Detection) []model.FactRequest {
	out := slices.Clone(det.Requires)
	for _, name := range watched(det) {
		if !slices.ContainsFunc(out, func(r model.FactRequest) bool { return r.Fact == model.FactInstances && r.Name == name }) {
			out = append(out, model.FactRequest{Fact: model.FactInstances, Name: name})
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
