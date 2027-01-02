// Package inuse says for each finding what the machine does with the thing that the flaw is
// in, and makes the list of things to fix from the findings (docs/SPEC.md sections 5.4 and
// 5.5).
//
// Two rules hold everywhere. What is not in use has the flaw all the same: no verdict, no
// priority and no count changes here. And "not known" is what remains: that something does
// not run is said only when it is known what a use of it looks like, everything was looked at
// that would show one, and nothing starts it. One doubt, and nobody knows.
//
// It imports model, kernels and kernelparts and nothing else from provaset.
package inuse

import (
	"maps"
	"path"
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
	// needed are the packages that something in use needs, with the program of that one,
	// neededOutside those that one needs that can be reached through a port, and neededByAny
	// those that a program needs that every account can start. neededByNamed are needed by a
	// program that something names which starts on its own.
	needed, neededOutside, neededByAny, neededByNamed map[string]string

	parts   *kernelparts.Map
	kernel  *kernelparts.Machine
	place   kernelparts.Place
	placed  bool
	release string // of the kernel
}

// Rules says whether a build of the kernel has the build rules of a tree. asked is false when
// the content does not know the builds of this kernel one by one.
type Rules func(source, version, tree string) (shown, asked bool)

// New prepares the answers for a machine. parts and kernel are nil when the content has no
// parts of the kernel, or when the machine told nothing about them. rules can be nil.
func New(facts *model.Facts, live bool, parts *kernelparts.Map, kernel *kernelparts.Machine, rules Rules) *Judge {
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
		some := func(which func(*model.PackageUse) bool) map[string]string {
			from := map[string]string{}
			for i := range j.running.Packages {
				if u := &j.running.Packages[i]; which(u) {
					if from[u.Package] = u.Package; len(u.Programs) > 0 {
						from[u.Package] = u.Programs[0]
					}
				}
			}
			return j.needs(from)
		}
		j.needed = some(func(u *model.PackageUse) bool { return u.How != model.HowAnyAccount })
		j.neededOutside = some(func(u *model.PackageUse) bool { return u.Reach != model.ReachNone && u.Reach != "" })
		j.neededByAny = some(func(u *model.PackageUse) bool { return u.How == model.HowAnyAccount })
		j.neededByNamed = j.needs(j.running.NamedPackages)
	}
	if b, ok := kernels.Running(facts); ok && facts.OS != nil {
		j.place, j.placed = parts.TreeFor(facts.OS.ID, b.Source, b.Version)
		if rules != nil {
			if shown, asked := rules(b.Source, b.Version, j.place.Tree.Version); asked {
				j.place = j.place.Compared(shown)
			}
		}
		j.release = b.Version
	}
	return j
}

// Place is the tree of build rules for the kernel that runs. ok is false without one.
func (j *Judge) Place() (kernelparts.Place, bool) { return j.place, j.placed }

// Parts names the parts of the kernel that a flaw is in, for the kernel that runs. ok is
// false when the content does not say it, and when a file with the flaw is in no part: it is
// in the kernel itself, or nobody knows where.
func (j *Judge) Parts(id string) (names []string, ok bool) {
	if !j.placed || j.parts == nil {
		return nil, false
	}
	rules, ok := j.parts.Rules(id, j.place.Index)
	for _, r := range rules {
		if r.Part == "" {
			return nil, false
		}
		if !slices.Contains(names, r.Part) {
			names = append(names, r.Part)
		}
	}
	return names, ok && len(names) > 0
}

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
	if by := j.running.Named[name]; by != "" {
		return model.Use{State: model.UseNotKnown, How: model.HowNamed, Part: by}
	}
	if !j.running.Complete || j.running.JobsHidden {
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
			return j.closed(p)
		}
	}
	return model.Use{State: model.UseNotKnown, How: model.HowNotTold}
}

// closed is the answer for a program or a library outside of packages that no process has open.
func (j *Judge) closed(p model.Part) model.Use {
	if j.running == nil || !j.running.Complete || j.running.JobsHidden || strings.HasPrefix(p.Place, "~") {
		return model.Use{State: model.UseNotKnown, How: model.HowNotTold, Part: p.Name}
	}
	for _, file := range j.running.Started {
		if file == p.Place || strings.HasPrefix(file, strings.TrimSuffix(p.Place, "/")+"/") {
			return model.Use{State: model.UseNotKnown, How: model.HowNamed, Part: path.Base(file)}
		}
	}
	return model.Use{State: model.UseOnDisk, How: model.HowNotRunning, Part: p.Name}
}

// source is the answer for the package that a source was built into.
func (j *Judge) source(id, source, binary string) model.Use {
	fact, installed := j.facts.Pkg[binary]
	if installed && kernels.IsSource(ecosystem(fact.Manager), source) && kernels.IsImage(ecosystem(fact.Manager), binary) {
		u := j.ofKernel(id, binary)
		// The files with the flaw are in no kernel. A program that was built from the same source
		// can have them, such as perf, and then the question is what the machine does with that one.
		if u.How == model.HowNoKernel {
			if tools := j.tools(); len(tools) > 0 {
				if t := j.packages(source, tools); t.State.Rank() > u.State.Rank() {
					return t
				}
			}
		}
		return u
	}
	names := j.bySource[source]
	if len(names) == 0 && installed {
		names = []string{binary}
	}
	return j.packages(source, names)
}

// tools are the installed packages with a program from the source of a kernel.
func (j *Judge) tools() (names []string) {
	for source, all := range j.bySource {
		for _, name := range all {
			if eco := ecosystem(j.facts.Pkg[name].Manager); kernels.IsSource(eco, source) && kernels.IsTool(eco, name) {
				names = append(names, name)
			}
		}
	}
	slices.Sort(names)
	return names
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
	for _, name := range names {
		if u := j.uses[name]; u != nil && (best == nil || slices.Index(uses, u.How) < slices.Index(uses, best.How)) {
			best = u
		}
	}
	if best != nil && best.How != model.HowAnyAccount {
		return used(best)
	}
	var out *model.Use
	take := func(u model.Use) {
		if out == nil || u.State.Rank() > out.State.Rank() {
			out = &u
		}
	}
	if best != nil {
		take(used(best))
	}
	if !j.running.Complete {
		take(model.Use{State: model.UseNotKnown, How: model.HowNotTold})
	} else if atStart[source] || firmwareRE.MatchString(source) {
		take(model.Use{State: model.UseNotKnown, How: model.HowAtStart})
	}
	for _, name := range names {
		if out != nil && out.State == model.UseNotKnown {
			break
		}
		if j.uses[name] == nil {
			if u, ok := j.unused(source, name); ok {
				take(u)
			}
		}
	}
	if out == nil {
		// Not one of the packages has a file that somebody could use.
		return model.Use{State: model.UseNotKnown, How: model.HowRead}
	}
	return *out
}

// uses are the ways to use a package, the most urgent first.
var uses = []model.UseHow{model.HowRuns, model.HowOnDemand, model.HowStarts, model.HowScheduled, model.HowAtLogin, model.HowAnyAccount}

func used(u *model.PackageUse) model.Use {
	out := model.Use{State: model.UseNow, How: u.How}
	if u.How == model.HowAnyAccount {
		out.State = model.UseCanStart
	}
	if len(u.Programs) > 0 {
		out.Part = u.Programs[0]
	}
	return out
}

// unused is the answer for a package that nothing was seen to use, after a look that could see
// every process. ok is false for a package without a file that somebody could use.
func (j *Judge) unused(source, name string) (u model.Use, ok bool) {
	unknown := func(how model.UseHow, part string) (model.Use, bool) {
		return model.Use{State: model.UseNotKnown, How: how, Part: part}, true
	}
	x := j.running.Looks[name]
	if !x.Read {
		return unknown(model.HowNoList, "")
	}
	if !x.Programs && !x.Libraries && !x.Modules && !x.Code && !x.Data {
		return u, false
	}
	starts := x.Programs || x.Code
	switch {
	case x.NamedBy != "":
		return unknown(model.HowNamed, x.NamedBy)
	case x.Web && j.running.Web != "" && (x.Served || !x.Told):
		return unknown(model.HowRead, j.running.Web) // whoever asks for the page starts it
	case readByOthers[source]:
		return unknown(model.HowRead, "")
	case j.neededOutside[name] != "":
		return unknown(model.HowNeeded, j.neededOutside[name]) // a connection can be the first one that needs it
	case j.neededByAny[name] != "" && j.needed[name] == "":
		return model.Use{State: model.UseCanStart, How: model.HowAnyAccount, Part: j.neededByAny[name]}, true
	case j.running.JobsHidden && (starts || !x.Told), x.RightsHidden && (x.Programs || !x.Told):
		return unknown(model.HowNotTold, "")
	case x.Told && !x.LastUsed.IsZero():
		return unknown(model.HowRecent, x.LastFile)
	case x.Told:
		// Nobody has started it or read one of its files for weeks.
	case x.Code || x.Modules || !x.Programs && !x.Libraries:
		return unknown(model.HowRead, "") // no process shows what it reads
	case j.needed[name] != "":
		return unknown(model.HowNeeded, j.needed[name])
	case j.neededByNamed[name] != "":
		return unknown(model.HowNeeded, j.neededByNamed[name])
	case j.running.OthersRun != "":
		return unknown(model.HowUnknownRun, j.running.OthersRun)
	}
	return model.Use{State: model.UseOnDisk, How: model.HowNotRunning}, true
}

// needs follows what some packages need, and returns for each package the program that needs
// it. A server loads a library only when somebody logs in, and no process shows it before.
func (j *Judge) needs(from map[string]string) map[string]string {
	out := map[string]string{}
	var next []string
	installed := func(name string) bool { _, ok := j.facts.Pkg[name]; return ok }
	add := func(name, by string) {
		names := []string{name}
		if !installed(name) {
			names = j.facts.Depends[name] // a name that several packages stand for
		}
		for _, n := range names {
			if installed(n) && out[n] == "" {
				out[n] = by
				next = append(next, n)
			}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(from)) {
		for _, n := range j.facts.Depends[name] {
			add(n, from[name])
		}
	}
	for len(next) > 0 {
		name := next[0]
		next = next[1:]
		if forInstalling[name] {
			continue
		}
		for _, n := range j.facts.Depends[name] {
			add(n, out[name])
		}
	}
	return out
}

// forInstalling are packages that others need while they are installed and not when they run.
// What these need is no need of the others.
var forInstalling = map[string]bool{"adduser": true, "debconf": true, "ucf": true, "init-system-helpers": true, "sensible-utils": true, "lsb-base": true, "dpkg": true, "install-info": true, "passwd": true, "update-inetd": true, "dbconfig-common": true}

// atStart are packages that a machine uses while it starts, and firmwareRE those with
// programs that run beside the kernel. No process shows either of them.
var atStart = map[string]bool{
	"grub2": true, "grub2-signed": true, "grub2-unsigned": true, "grub": true, "shim": true, "shim-signed": true, "shim-unsigned-x64": true, "syslinux": true, "dracut": true,
	"initramfs-tools": true, "intel-microcode": true, "amd64-microcode": true, "microcode_ctl": true, "ucode-intel": true, "mokutil": true, "efivar": true,
}

var firmwareRE = regexp.MustCompile(`(^|-)firmware(-|$)`)

// readByOthers are packages with data that programs of other packages read.
var readByOthers = map[string]bool{"ca-certificates": true, "tzdata": true, "edk2": true, "seabios": true, "publicsuffix": true, "mime-support": true, "media-types": true}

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
		if u := j.uses[name]; u != nil && slices.Contains([]model.UseHow{model.HowRuns, model.HowOnDemand, model.HowStarts}, u.How) {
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
	used, old := map[string]model.UseHow{}, map[string]bool{}
	if r := facts.Running; r != nil {
		out.Programs, out.Ports, out.Complete, out.NotKnown = r.Programs, r.Ports, r.Complete, r.NotKnown
		for _, p := range r.Packages {
			used[p.Package], old[p.Package] = p.How, p.Old
		}
	}
	for name, p := range facts.Pkg {
		x := model.InventoryPackage{Name: name, Version: p.Version, Arch: p.Arch, InUse: used[name], Old: old[name]}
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
