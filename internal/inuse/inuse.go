// Package inuse says for each finding what the machine does with the thing that the flaw is
// in, and makes the list of things to fix from the findings (docs/SPEC.md sections 5.4 and
// 5.5).
//
// Two rules hold everywhere. What is not in use has the flaw all the same: no verdict, no
// priority and no count changes here. And what nobody could look at counts like something
// in use.
//
// It imports model, kernels, kernelparts and vercmp and nothing else from provaset.
package inuse

import (
	"regexp"
	"slices"
	"strings"

	"provaset/internal/kernelparts"
	"provaset/internal/kernels"
	"provaset/internal/model"
)

// Judge knows what one machine has in use.
type Judge struct {
	facts *model.Facts
	// uses are the installed packages that something uses, bySource the names of the
	// installed packages by the source that they were built from.
	uses     map[string]*model.PackageUse
	bySource map[string][]string
	// running is nil on a target where nobody looked.
	running *model.RunningFact
	live    bool

	parts   *kernelparts.Map
	kernel  *kernelparts.Machine
	place   kernelparts.Place
	placed  bool
	release string // of the kernel
}

// New prepares the answers for a machine. parts and kernel are nil when the content has no
// parts of the kernel, or when the machine told nothing about them.
func New(facts *model.Facts, live bool, parts *kernelparts.Map, kernel *kernelparts.Machine) *Judge {
	j := &Judge{facts: facts, uses: map[string]*model.PackageUse{}, bySource: map[string][]string{}, running: facts.Running, live: live, parts: parts, kernel: kernel}
	for name, p := range facts.Pkg {
		source, _ := kernels.Alias(p.EffectiveSource(name), "")
		j.bySource[source] = append(j.bySource[source], name)
	}
	for _, names := range j.bySource {
		slices.Sort(names)
	}
	if j.running != nil {
		for i := range j.running.Packages {
			j.uses[j.running.Packages[i].Package] = &j.running.Packages[i]
		}
	}
	if b, ok := kernels.Running(facts); ok && facts.OS != nil {
		j.place, j.placed = parts.TreeFor(facts.OS.ID, b.Source, b.Version)
		j.release = b.Version
	}
	return j
}

// Place is the tree of build rules for the kernel that runs. ok is false without one.
func (j *Judge) Place() (kernelparts.Place, bool) { return j.place, j.placed }

// Mark writes into each finding what is in use of it. A finding that is not about
// something installed gets nothing.
func (j *Judge) Mark(findings []model.Finding) {
	for i := range findings {
		f := &findings[i]
		if !f.Verdict.Affected() && f.Verdict != model.VerdictPotential && f.Verdict != model.VerdictVersionUnknown {
			continue
		}
		f.InUse = j.Of(f)
	}
}

// MarkSystems does the same for a target that is one system, a device or a machine with
// Windows: what a flaw of the system is in runs. Of its programs nobody knows anything.
func MarkSystems(findings []model.Finding) {
	for i := range findings {
		for _, a := range findings[i].Affected {
			if a.Ecosystem == model.EcosystemDevice || a.Ecosystem == model.EcosystemWindows {
				findings[i].InUse = &model.Use{State: model.UseNow, How: model.HowRuns, Part: a.Source}
			}
		}
	}
}

// Of is the answer for one finding: the most urgent one of its packages. Nil means that the
// finding names no package, no program and no library.
func (j *Judge) Of(f *model.Finding) *model.Use {
	var best *model.Use
	take := func(u model.Use) {
		if best == nil || u.State.Rank() > best.State.Rank() {
			best = &u
		}
	}
	for _, a := range f.Affected {
		take(j.package_(f.ID, a))
	}
	if best == nil && f.Package != "" {
		// A finding with an unknown version names the package alone.
		if p, ok := j.facts.Pkg[f.Package]; ok {
			source, _ := kernels.Alias(p.EffectiveSource(f.Package), "")
			take(j.source(f.ID, source, f.Package))
		} else if _, product := j.facts.Product[f.Package]; product {
			take(j.product(f.Package))
		}
	}
	return best
}

// product is the answer for a program that prints its version and that no package brought.
func (j *Judge) product(name string) model.Use {
	switch {
	case !j.live:
		return model.Use{State: model.UseNotKnown, How: model.HowOffline}
	case j.running == nil:
		return model.Use{State: model.UseNotKnown, How: model.HowNotTold}
	}
	for _, p := range j.running.Programs {
		if p.Name == name || p.Name == "java" && name == "tomcat" {
			how := model.HowRuns
			if p.Processes == 0 {
				how = p.Starts
			}
			return model.Use{State: model.UseNow, How: how, Part: p.Name}
		}
	}
	if !j.running.Complete {
		return model.Use{State: model.UseNotKnown, How: model.HowNotTold}
	}
	return model.Use{State: model.UseOnDisk, How: model.HowNotRunning}
}

func (j *Judge) package_(id string, a model.AffectedPackage) model.Use {
	if a.Place != "" {
		return j.outside(a)
	}
	return j.source(id, a.Source, a.Package)
}

// outside is the answer for a program or a library that no package brought.
func (j *Judge) outside(a model.AffectedPackage) model.Use {
	for _, p := range j.facts.Parts {
		if p.Name == a.Source && p.Place == a.Place && p.Open != nil {
			if *p.Open {
				return model.Use{State: model.UseNow, How: model.HowRuns, Part: p.Name}
			}
			return model.Use{State: model.UseOnDisk, How: model.HowNotRunning, Part: p.Name}
		}
	}
	return model.Use{State: model.UseNotKnown, How: model.HowNotTold}
}

// source is the answer for the package that a source was built into.
func (j *Judge) source(id, source, binary string) model.Use {
	fact, installed := j.facts.Pkg[binary]
	if installed && kernels.IsSource(ecosystem(fact.Manager), source) && kernels.IsImage(ecosystem(fact.Manager), binary) {
		return j.ofKernel(id, binary)
	}
	names := j.bySource[source]
	if len(names) == 0 && installed {
		names = []string{binary}
	}
	return j.packages(source, names)
}

func ecosystem(manager string) model.Ecosystem {
	for _, e := range []model.Ecosystem{model.EcosystemDeb, model.EcosystemRPM, model.EcosystemAPK} {
		if e.Manager() == manager {
			return e
		}
	}
	return ""
}

// ofKernel looks a flaw of the kernel up in the parts. It is about the kernel that runs. An
// installed one that does not run has nothing in use, and it can be the next to start.
func (j *Judge) ofKernel(id, binary string) model.Use {
	switch {
	case !j.live:
		return model.Use{State: model.UseNotKnown, How: model.HowOffline}
	case !j.placed || j.parts == nil:
		return model.Use{State: model.UseNotKnown, How: model.HowNoData}
	case j.kernel == nil:
		return model.Use{State: model.UseNotKnown, How: model.HowNoList}
	}
	return j.parts.Judge(id, j.place, j.kernel)
}

// packages is the answer for the packages of one source.
func (j *Judge) packages(source string, names []string) model.Use {
	if !j.live {
		return model.Use{State: model.UseNotKnown, How: model.HowOffline}
	}
	if j.running == nil || len(names) == 0 {
		return model.Use{State: model.UseNotKnown, How: model.HowNotTold}
	}
	var best *model.PackageUse
	order := []model.UseHow{model.HowRuns, model.HowOnDemand, model.HowStarts, model.HowAnyAccount}
	for _, name := range names {
		if u := j.uses[name]; u != nil && (best == nil || slices.Index(order, u.How) < slices.Index(order, best.How)) {
			best = u
		}
	}
	if best != nil {
		out := model.Use{State: model.UseNow, How: best.How}
		if len(best.Programs) > 0 {
			out.Part = best.Programs[0]
		}
		return out
	}
	switch {
	case !j.running.Complete:
		return model.Use{State: model.UseNotKnown, How: model.HowNotTold}
	case atStart[source] || firmwareRE.MatchString(source):
		return model.Use{State: model.UseNotKnown, How: model.HowAtStart}
	case readByOthers[source] || slices.ContainsFunc(names, j.read):
		return model.Use{State: model.UseNotKnown, How: model.HowRead}
	}
	return model.Use{State: model.UseOnDisk, How: model.HowNotRunning}
}

// atStart are packages that a machine uses while it starts, and firmwareRE those with
// programs that run beside the kernel. No process shows either of them.
var atStart = map[string]bool{
	"grub2": true, "grub2-signed": true, "grub2-unsigned": true, "grub": true, "shim": true, "shim-signed": true, "shim-unsigned-x64": true, "syslinux": true, "dracut": true,
	"initramfs-tools": true, "intel-microcode": true, "amd64-microcode": true, "microcode_ctl": true, "ucode-intel": true, "mokutil": true, "efivar": true,
}

var firmwareRE = regexp.MustCompile(`(^|-)firmware(-|$)`)

// readByOthers are packages with data that programs read and do not map.
var readByOthers = map[string]bool{"ca-certificates": true, "tzdata": true, "edk2": true, "seabios": true, "publicsuffix": true, "mime-support": true, "media-types": true}

// modulesOf matches the names of packages that hold programs in a language, as Debian,
// Red Hat, SUSE and Alpine write them. Their files are read when they are needed, and no
// process shows which ones it has read.
var modulesOf = map[string]*regexp.Regexp{
	"python": regexp.MustCompile(`^(python[0-9.]*|py3|pypy3?)-`),
	"perl":   regexp.MustCompile(`^(perl-|lib.*-perl$|perl[0-9.]*$)`),
	"ruby":   regexp.MustCompile(`^(ruby[0-9.]*-|rubygem-|rubygems)`),
	"php":    regexp.MustCompile(`^(php[0-9.]*-|php-)`),
	"node":   regexp.MustCompile(`^(node-|nodejs-|npm$)`),
	"java":   regexp.MustCompile(`(^lib.*-java$|^java-|^apache-commons-|^jackson-|^log4j|^openjdk-|^tomcat)`),
}

// read reports whether a package holds programs in a language of which one runs.
func (j *Judge) read(name string) bool {
	return slices.ContainsFunc(j.running.Interpreters, func(language string) bool { return modulesOf[language] != nil && modulesOf[language].MatchString(name) })
}

// Users are the programs that use the packages of a source, and from where the widest of
// them can be reached.
func (j *Judge) Users(source, binary string) (programs []string, reach model.Reach, old bool) {
	if j.running == nil {
		return nil, "", false
	}
	names := j.bySource[source]
	if len(names) == 0 {
		names = []string{binary}
	}
	for _, name := range names {
		if u := j.uses[name]; u != nil && u.How != model.HowAnyAccount {
			programs = append(programs, u.Programs...)
			reach, old = model.Wider(reach, u.Reach), old || u.Old
		}
	}
	slices.Sort(programs)
	programs = slices.Compact(programs)
	if len(programs) > model.MaxUsers {
		programs = programs[:model.MaxUsers]
	}
	return programs, reach, old
}

// Inventory is the list for the page of a machine: what runs, what listens, the kernel, and
// every installed package with its version and maker.
func Inventory(facts *model.Facts) *model.Inventory {
	if facts == nil || facts.Pkg == nil && facts.Running == nil {
		return nil
	}
	out := &model.Inventory{Programs: []model.RunningProgram{}, Packages: []model.InventoryPackage{}, Kernel: facts.KernelParts}
	used := map[string]model.UseHow{}
	if r := facts.Running; r != nil {
		out.Programs, out.Ports, out.Complete, out.NotKnown = r.Programs, r.Ports, r.Complete, r.NotKnown
		for _, p := range r.Packages {
			used[p.Package] = p.How
		}
	}
	for name, p := range facts.Pkg {
		x := model.InventoryPackage{Name: name, Version: p.Version, Arch: p.Arch, InUse: used[name]}
		if p.Source != name {
			x.Source = p.Source
		}
		if x.Maker = p.Vendor; x.Maker == model.NoVendor {
			x.Maker = ""
		}
		out.Packages = append(out.Packages, x)
	}
	slices.SortFunc(out.Packages, func(a, b model.InventoryPackage) int { return strings.Compare(a.Name, b.Name) })
	return out
}
