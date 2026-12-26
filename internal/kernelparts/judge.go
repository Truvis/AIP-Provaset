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
	// LoadingOff is kernel.modules_disabled.
	LoadingOff bool
	// Settings are those of the build that are on: 'y' or 'm'.
	Settings map[string]byte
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
			return m.at(i, distro), true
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

func (m *Map) at(i int, distro string) Place {
	t := m.Trees[i]
	return Place{Index: i, Tree: t, Proven: slices.ContainsFunc(t.Checked, func(c Check) bool { return c.Distro == distro })}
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
	case len(rules) == 0:
		return model.Use{State: model.UseNotBuilt, How: model.HowNoKernel}
	}
	best := model.Use{}
	for i, r := range rules {
		if u := machine.judge(r, at.Proven); i == 0 || u.State.Rank() > best.State.Rank() {
			best = u
		}
	}
	return best
}

// value is what the settings of a build say about a list of them.
type value byte

const (
	off     value = iota // one of them is off, whatever the others are
	unclear              // a condition that nobody could read
	asPart               // on, and one of them makes a part
	on                   // all are on, in the kernel itself
)

func (k *Machine) value(settings []string, unsure bool) value {
	out := on
	for _, s := range settings {
		switch k.Settings[s] {
		case 'y':
		case 'm':
			out = min(out, asPart)
		default:
			return off
		}
	}
	if unsure {
		return min(out, unclear)
	}
	return out
}

func (k *Machine) judge(r Rule, proven bool) model.Use {
	use := func(s model.UseState, how model.UseHow) model.Use { return model.Use{State: s, How: how, Part: r.Part} }
	proven = proven && k.SameBuild && k.Settings != nil
	own, piece := unclear, unclear
	if k.Settings != nil {
		own, piece = k.value(r.Needs, r.Unsure), k.value(r.Piece, r.Unsure)
	}
	if r.Part != "" && (k.Loaded[r.Part] || k.BuiltIn[r.Part] || k.OnDisk[r.Part]) {
		// The part is there. When its own settings say that it cannot be, the rules are not
		// those of this build, and only the lists count.
		if own != off && piece == off && proven {
			return use(model.UseNotBuilt, model.HowNoSetting)
		}
		switch {
		case k.Loaded[r.Part]:
			return use(model.UseNow, model.HowLoaded)
		case k.BuiltIn[r.Part]:
			return use(model.UseNow, model.HowBuiltIn)
		case k.Loaded == nil || k.BuiltIn == nil:
			return use(model.UseNotKnown, model.HowNoList)
		case !k.SameBuild:
			// The lists on the disk are those of the next build. What is loaded is not.
			return use(model.UseOnDisk, model.HowNotLoaded)
		case k.Blocked != nil && k.Blocked(r.Part):
			return use(model.UseBlocked, model.HowBlocked)
		case k.LoadingOff:
			return use(model.UseBlocked, model.HowLoadingOff)
		}
		return use(model.UseOnDisk, model.HowNotLoaded)
	}
	if r.Part == "" && len(r.Needs)+len(r.Piece) == 0 && !r.Unsure {
		return use(model.UseNow, model.HowBuiltIn) // every kernel has it
	}
	if k.Settings == nil {
		return use(model.UseNotKnown, model.HowNoList)
	}
	switch v := min(own, piece); {
	case v == on:
		return use(model.UseNow, model.HowBuiltIn)
	case v == off && !k.SameBuild:
		return use(model.UseNotKnown, model.HowOtherBuild)
	case v == off && proven && (r.Part == "" || k.Loaded != nil && k.BuiltIn != nil && k.OnDisk != nil):
		return use(model.UseNotBuilt, model.HowNoSetting)
	case v == asPart && k.Built[r.Part]:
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
		return r.Part != "" && !k.Loaded[r.Part] && !k.BuiltIn[r.Part] && !k.OnDisk[r.Part] && min(k.value(r.Needs, r.Unsure), k.value(r.Piece, r.Unsure)) == asPart
	})
}
