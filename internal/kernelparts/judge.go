package kernelparts

import (
	"regexp"
	"slices"
	"strconv"
	"strings"

	"provaset/internal/kernels"
	"provaset/internal/model"
)

// Machine is what a machine says about the parts of the kernel that runs. A nil map is a
// list that could not be read.
type Machine struct {
	Loaded, BuiltIn, OnDisk map[string]bool
	// Built are the parts that were made when this kernel was built, wherever they are now.
	// It is read only when the settings name a part that is not on the disk.
	Built map[string]bool
	// Blocked says whether modprobe is told not to load a part. Nil when that is not known.
	Blocked func(part string) bool
	// Listed says whether a "blacklist" line names a part. It takes the names away by which a
	// device or a protocol asks for the part, and no other way to load it.
	Listed func(part string) bool
	// Buses are the kinds of buses on which a part waits for a device: "pci", "usb".
	Buses map[string][]string
	// LoadingOff is kernel.modules_disabled.
	LoadingOff bool
	// Settings are those that the configuration of the build names: 'y' or 'm' for one that is
	// on, 'n' for one that it calls off or that has another value. A setting that it does not
	// name at all is not in the map.
	Settings map[string]byte
	// Asks is what the kernel has loaded by itself when somebody asks for it. Nil when that
	// could not be read.
	Asks *Asks
	// SameBuild is true when the lists and the settings belong to the build that runs, and not
	// to another one of the same name.
	SameBuild bool
}

var enterpriseRE = regexp.MustCompile(`\.el([0-9]+)(?:_[0-9]+)?(?:[.+]|$)`)

// Place is the tree whose build rules are asked for a kernel.
type Place struct {
	Index int
	Tree  Tree
	// Proven is true when the tree is the one of the kernel, and its rules passed the check
	// against a real build of this distribution.
	Proven bool
	// NotCompared is true when the content knows the builds of this kernel one by one, and does
	// not say that this one has the rules of the tree. Somebody can have changed one of them.
	NotCompared bool
	// Older is true when the tree is that of another minor release than the kernel. Red Hat
	// puts new sources and new settings into a minor release, so a setting that the
	// configuration does not name can be one that this kernel does not have yet, and the file
	// is in it under an older rule.
	Older bool
}

// families are the distributions that build the kernel of another one from its sources.
var families = map[string]string{"rocky": "rhel", "almalinux": "rhel", "almalinux-kitten": "rhel", "centos": "rhel", "ol": "rhel"}

// TreeFor finds the tree for a kernel by its source package and version. ok is false when
// the version cannot be read. A series without a tree of its own gets the next newer one,
// because the files have the names of the newest kernel, and then nothing is proven.
func (m *Map) TreeFor(distro, source, version string) (p Place, ok bool) {
	if m == nil {
		return p, false
	}
	if of := families[distro]; of != "" {
		distro = of
	}
	if e := enterpriseRE.FindStringSubmatch(version); e != nil && !strings.Contains(source, "uek") {
		if i := slices.IndexFunc(m.Trees, func(t Tree) bool { return t.Name == "el"+e[1] }); i >= 0 {
			p := m.at(i, distro)
			p.Older = minor(version) == "" || minor(version) != minor(p.Tree.Version)
			return p, true
		}
	}
	major, minor, ok := series(kernels.UpstreamSeries(version))
	if !ok {
		return p, false
	}
	best, bestAt := -1, 0
	for i, t := range m.Trees {
		a, b, plain := series(t.Name)
		if !plain {
			continue
		}
		at := a*1000 + b
		switch want := major*1000 + minor; {
		case at == want:
			return m.at(i, distro), true
		case best < 0, at > want && (bestAt < want || at < bestAt), at < want && bestAt < want && at > bestAt:
			best, bestAt = i, at
		}
	}
	return Place{Index: best, Tree: m.Trees[max(best, 0)]}, best >= 0
}

// Compared corrects a place with what the content says about the build that runs: shown is true
// when its build rules are those of the tree.
func (p Place) Compared(shown bool) Place {
	p.NotCompared = !shown
	return p
}

func (m *Map) at(i int, distro string) Place {
	t := m.Trees[i]
	return Place{Index: i, Tree: t, Proven: slices.ContainsFunc(t.Checked, func(c Check) bool { return c.Distro == distro })}
}

// minor is what the builds of one minor release of Red Hat have in common: 5.14.0-741.
func minor(version string) string {
	upstream, build, ok := strings.Cut(version, "-")
	if !ok {
		return ""
	}
	number, _, _ := strings.Cut(build, ".")
	return upstream + "-" + number
}

func series(s string) (major, minor int, ok bool) {
	a, b, found := strings.Cut(s, ".")
	if !found {
		return 0, 0, false
	}
	major, err1 := strconv.Atoi(a)
	minor, err2 := strconv.Atoi(b)
	return major, minor, err1 == nil && err2 == nil
}

// Judge says what a machine does with the part that a flaw is in. A flaw in several parts
// is in use when one of them is.
func (m *Map) Judge(id string, at Place, machine *Machine) model.Use {
	rules, ok := m.Rules(id, at.Index)
	switch {
	case !ok:
		return model.Use{State: model.UseNotKnown, How: model.HowNoData}
	case len(rules) == 0 && at.NotCompared:
		return model.Use{State: model.UseNotKnown, How: model.HowNewBuild}
	case len(rules) == 0:
		return model.Use{State: model.UseNotBuilt, How: model.HowNoKernel}
	}
	best := model.Use{}
	for i, r := range rules {
		if u := machine.judge(r, at); i == 0 || u.State.Rank() > best.State.Rank() {
			best = u
		}
	}
	return best
}

// value is what the settings of a build say about a list of them.
type value byte

const (
	off     value = iota // one of them is off, whatever the others are
	unclear              // nobody can say
	asPart               // on, and one of them makes a part
	on                   // all are on, in the kernel itself
)

// architectures are the settings of which exactly one is on. The configuration names no
// other one, and that is a proof.
var architectures = []string{"ALPHA", "ARC", "ARM", "ARM64", "CSKY", "HEXAGON", "IA64", "LOONGARCH", "M68K", "MICROBLAZE", "MIPS", "NIOS2", "OPENRISC", "PARISC", "PPC", "RISCV", "S390", "SPARC", "SUPERH", "UML", "X86", "XTENSA"}

func (k *Machine) otherArchitecture(setting string) bool {
	return k.Settings[setting] != 'y' && slices.Contains(architectures, setting) && slices.ContainsFunc(architectures, func(a string) bool { return k.Settings[a] == 'y' })
}

// value reads a list of settings. A rule with a condition that nobody could read, or one that
// was taken from another tree because this one does not have the file under its name of today,
// never proves that something is off: the same code can depend on other settings here.
func (k *Machine) value(settings []string, unsure bool, at Place) value {
	out := on
	for _, s := range settings {
		switch v, named := k.Settings[s]; {
		case v == 'y':
		case v == 'm':
			out = min(out, asPart)
		case k.otherArchitecture(s):
			return off
		case unsure || at.Older && !named:
			out = unclear
		default:
			return off
		}
	}
	if unsure && out == on {
		return unclear
	}
	return out
}

func (k *Machine) judge(r Rule, at Place) model.Use {
	use := func(s model.UseState, how model.UseHow) model.Use { return model.Use{State: s, How: how, Part: r.Part} }
	rules := at.Proven && k.SameBuild && k.Settings != nil
	proven := rules && !at.NotCompared
	lists := k.Loaded != nil && k.BuiltIn != nil && k.OnDisk != nil
	own, piece := unclear, unclear
	if k.Settings != nil {
		own, piece = k.value(r.Needs, r.Unsure, at), k.value(r.Piece, r.Unsure, at)
	}
	v := min(own, piece)
	if r.Part != "" && (k.Loaded[r.Part] || k.BuiltIn[r.Part] || k.OnDisk[r.Part]) {
		// The part is there. When its own settings say that it cannot be, the rules are not
		// those of this build, and only the lists count.
		if own != off && piece == off && proven {
			return model.Use{State: model.UseNotBuilt, How: model.HowNoSetting} // one file of it, so its name would mislead
		}
		if own != off && piece == off && rules {
			return model.Use{State: model.UseNotKnown, How: model.HowNewBuild}
		}
		switch {
		case k.Loaded[r.Part]:
			return use(model.UseNow, model.HowLoaded)
		case k.BuiltIn[r.Part]:
			return use(model.UseNow, model.HowBuiltIn)
		case !lists:
			return use(model.UseNotKnown, model.HowNoList)
		case !k.SameBuild:
			// The lists on the disk are those of the next build.
			return use(model.UseNotKnown, model.HowOtherBuild)
		case v == on:
			// arch/x86/kernel/kvm.c is no piece of the part kvm: the one on the disk has the name alone.
			return use(model.UseNow, model.HowBuiltIn)
		case v == unclear && !slices.ContainsFunc(r.Needs, func(s string) bool { return k.Settings[s] == 'm' }):
			return use(model.UseNotKnown, model.HowNoData) // no setting makes it a part here, so the one on the disk can be another one with this name
		case k.Stopped(r.Part):
			return use(model.UseBlocked, model.HowBlocked)
		case k.LoadingOff:
			return use(model.UseBlocked, model.HowLoadingOff)
		}
		switch k.canLoad(r.Part) {
		case yes:
			return use(model.UseCanStart, model.HowLoadable)
		case maybe:
			return use(model.UseNotKnown, model.HowNoList)
		}
		return use(model.UseOnDisk, model.HowNotLoaded)
	}
	if r.Part == "" && len(r.Needs)+len(r.Piece) == 0 && !r.Unsure {
		return use(model.UseNow, model.HowBuiltIn) // every kernel has it
	}
	if k.Settings == nil {
		return use(model.UseNotKnown, model.HowNoList)
	}
	switch {
	case v == on:
		return use(model.UseNow, model.HowBuiltIn)
	case v != unclear && !k.SameBuild:
		return use(model.UseNotKnown, model.HowOtherBuild)
	case v == off && proven && (r.Part == "" || lists):
		return use(model.UseNotBuilt, model.HowNoSetting)
	case v == off && rules && (r.Part == "" || lists):
		return use(model.UseNotKnown, model.HowNewBuild) // another rule can put the file into the kernel without this setting
	case v == asPart && lists && k.Built[r.Part] && at.NotCompared:
		return use(model.UseNotKnown, model.HowNewBuild) // another rule can put the file into the kernel, and the part keeps its name
	case v == asPart && lists && k.Built[r.Part]:
		return use(model.UseNotInstalled, model.HowNoPackage)
	case v == asPart:
		return use(model.UseNotKnown, model.HowNoList) // it has to be somewhere, and it is not there
	}
	return use(model.UseNotKnown, model.HowNoData) // the build rules do not say it for this kernel
}

// Missing reports whether a flaw is in a part that the settings of the build name and that
// is not on the disk. Only then the list of what was built is worth reading.
func (m *Map) Missing(id string, at Place, k *Machine) bool {
	rules, _ := m.Rules(id, at.Index)
	return k.Settings != nil && slices.ContainsFunc(rules, func(r Rule) bool {
		return r.Part != "" && !k.Loaded[r.Part] && !k.BuiltIn[r.Part] && !k.OnDisk[r.Part] && min(k.value(r.Needs, r.Unsure, at), k.value(r.Piece, r.Unsure, at)) == asPart
	})
}
