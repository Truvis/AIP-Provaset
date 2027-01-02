package eval

import (
	"fmt"
	"slices"

	"provaset/internal/model"
)

// A package that has the fix says what the next start of its program is. This
// file looks at the programs that are in use: a process from before the update
// still has the old code, and a build that no package installed is none of the
// distribution's business. And a package that was removed says nothing about the
// server that still runs from its file.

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
// for what is in use, "" when nothing speaks against it. old is true when what is in
// use is the same package from before its update.
func (a *applicability) runsOther(d rowDecision, programs []string) (why string, old bool) {
	if d.state != model.ApplicabilityNotAffected || d.row == nil || d.product != "" || d.row.Status == model.StatusNotAffected {
		return "", false
	}
	if d.row.Introduced != "" {
		if c, err := a.compare(d.row.Ecosystem.Scheme(), d.installed, d.row.Introduced); err == nil && c < 0 {
			return "", false // an older process has an even older version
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
				return fmt.Sprintf("%s has the fix on disk, and %s still runs from a program file of before the update: it has to be restarted", d.pkg+" "+d.installed, who), true
			case (inUse || i.Enabled != nil && *i.Enabled) && i.Exe != "" && !packaged(i.Exe):
				return fmt.Sprintf("another build of %s is in use, %s, and the version of the package %s says nothing about it", who, i.Exe, d.pkg), false
			}
		}
	}
	return "", false
}

// Orphan is a process of a program that a detection is about, on a target where no
// package of it is installed.
type Orphan struct {
	// Program is "sshd", Name the unit or the process.
	Program, Name string
	// Removed is true when its program file is known to be gone. Otherwise the
	// account is not told which file the process runs.
	Removed bool
}

// Orphans returns the processes that still run after the packages that the rows of
// a detection name were removed. It is empty when one of them is installed, when
// the distribution never had the flaw, and for a program file that stands in its
// place: somebody else built that one, and the rows are not about it.
func Orphans(det *model.Detection, facts *model.Facts, opts Options) []Orphan {
	if det == nil || facts == nil || len(facts.Instances) == 0 {
		return nil
	}
	if d, err := decideRows(det, facts, opts); err != nil || d.state != model.ApplicabilityNotApplicable || neverHere(det, facts) {
		return nil
	}
	var out []Orphan
	for _, name := range watched(det) {
		for _, i := range facts.Instances[name] {
			if i.Running == nil || !*i.Running {
				continue
			}
			switch {
			case i.Replaced != nil && *i.Replaced:
				out = append(out, Orphan{name, i.Name, true})
			case i.Replaced == nil && i.Exe == "":
				out = append(out, Orphan{name, i.Name, false})
			}
		}
	}
	return out
}

// rowHere returns the first row of a detection for a package of this release.
func rowHere(det *model.Detection, facts *model.Facts) *model.Row {
	for i := range det.Applicability.Rows {
		r := &det.Applicability.Rows[i]
		if r.Ecosystem != model.EcosystemProduct && r.Status != model.StatusNotAffected && facts.OS != nil && facts.OS.ID == r.Distro && model.ReleaseMatches(r.Release, facts.OS.VersionID) {
			return r
		}
	}
	return nil
}

// neverHere reports whether every row for the platform says that it never had the
// flaw, and there is one.
func neverHere(det *model.Detection, facts *model.Facts) bool {
	n := 0
	for _, r := range det.Applicability.Rows {
		if r.Ecosystem == model.EcosystemProduct || facts.OS == nil || facts.OS.ID != r.Distro || !model.ReleaseMatches(r.Release, facts.OS.VersionID) {
			continue
		}
		if n++; r.Status != model.StatusNotAffected {
			return false
		}
	}
	return n > 0
}

// says is the note for a finding.
func (o Orphan) says() string {
	who := o.Program
	if o.Name != "" && o.Name != o.Program {
		who += " (" + o.Name + ")"
	}
	if o.Removed {
		return "the package is not installed any more, and " + who + " still runs from a program file that was removed: it has to be stopped"
	}
	return "no package of it is installed, and " + who + " still runs: this account is not told which file it runs, so nobody can say which version it is"
}

// packaged reports whether a program file stands where the packages of a
// distribution put theirs.
func packaged(exe string) bool { return model.PackagedFile(exe) }
