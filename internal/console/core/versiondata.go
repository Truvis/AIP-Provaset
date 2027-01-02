package core

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"provaset/internal/kernels"
	"provaset/internal/model"
)

// VersionState says how far the version data of the feeds could answer for a
// machine at its last good scan. An empty list of findings means something
// only in state VersionFull.
type VersionState string

const (
	// VersionUnused: nothing had to be compared. The machine was not scanned
	// yet, or it is a web address, which has no list of packages, and its server
	// gave every detection an answer.
	VersionUnused VersionState = ""
	// VersionFull: every installed package was compared with a feed that was
	// read in full.
	VersionFull VersionState = "full"
	// VersionPartial: some packages or some flaws could not be compared, or a
	// web server gave some detections an answer and others not.
	VersionPartial VersionState = "partial"
	// VersionNone: the content has no version data for the release. Only
	// detections with a file of their own looked at the machine.
	VersionNone VersionState = "none"
	// VersionUnread: the list of installed packages or the release could not be
	// read, so nothing was compared. The content is not at fault.
	VersionUnread VersionState = "unread"
	// VersionUndecided: a web server that shows no version which a detection
	// could compare. Hiding it is common, and the flaws are there as before.
	VersionUndecided VersionState = "undecided"
)

// VersionStates returns the states that a filter can ask for.
func VersionStates() []VersionState {
	return []VersionState{VersionFull, VersionPartial, VersionNone, VersionUnread, VersionUndecided}
}

// Valid reports whether the state is one that a filter can ask for.
func (s VersionState) Valid() bool { return slices.Contains(VersionStates(), s) }

// Open reports whether something was left without an answer. A machine in such
// a state is never shown as one without problems.
func (s VersionState) Open() bool { return s != VersionUnused && s != VersionFull }

// Blind reports whether nothing was compared, although the scan was good. Nobody knows what
// is open on such a machine, as on one that was not scanned.
func (s VersionState) Blind() bool {
	return s == VersionNone || s == VersionUnread || s == VersionUndecided
}

// VersionCheck is what the version data said about a machine as a whole.
type VersionCheck struct {
	State VersionState `json:"state"`
	// Web is true for a web address. It has no packages, and State says whether
	// its server showed a version.
	Web bool `json:"web,omitempty"`
	// Platform is the release as Fix.Platform writes it, "debian 12".
	Platform string `json:"platform,omitempty"`
	// Files are the bundles that were used, ReadAt is when the oldest of their
	// feeds was read.
	Files  []string  `json:"files"`
	ReadAt time.Time `json:"read_at,omitzero"`
	// Packages is how many source packages were looked up.
	Packages int `json:"packages"`
	// NotChecked names packages that could not be compared and why, at most
	// MaxNotChecked. NotCheckedN is their number.
	NotChecked  []model.NotChecked `json:"not_checked"`
	NotCheckedN int                `json:"not_checked_n"`
	// Undetermined counts flaws about which a feed has no answer yet. They are
	// findings with the verdict version_unknown. WithoutRow counts flaws that
	// the feed of another release names for an installed package while the one
	// of this release makes no statement. They are in no list.
	Undetermined int `json:"undetermined"`
	WithoutRow   int `json:"without_row"`
	// Reasons says in sentences what is missing from the answer.
	Reasons []string `json:"reasons"`
	// EndOfSupport is the last day on which the release got security fixes,
	// when that day is over: "2026-08-31". Flaws that were found later are
	// often not in the feeds.
	EndOfSupport string `json:"end_of_support,omitempty"`
}

// Bounds of a VersionCheck. A machine writes a part of the text.
const (
	MaxNotChecked     = 200
	maxVersionReasons = 20
)

// Open reports whether an empty list of findings would say too much.
func (v VersionCheck) Open() bool { return v.State.Open() || v.EndOfSupport != "" }

// Text says in one sentence what the version data leaves open, "" when it
// covers the machine in full.
func (v VersionCheck) Text() string {
	platform := v.Platform
	if distro, release, ok := strings.Cut(platform, " "); ok && distro == strings.ToLower(distro) {
		platform = FixSystem(Fix{Distro: distro, Release: release}) // "Debian 10" for "debian 10"
	} else if platform == "" {
		platform = "this system"
	}
	// Who pays for longer support can have more. This is about what everybody gets.
	ended := strings.ToUpper(platform[:1]) + platform[1:] + " has had no free security fixes since " + DayInWords(v.EndOfSupport) + "."
	switch {
	case v.State == VersionUndecided:
		return "The server shows no version that a detection could compare, so nothing could be decided."
	case v.Web && v.State.Open():
		return "The server gave not every detection an answer, so a flaw can be missing."
	case v.State == VersionUnread:
		text := "The list of installed packages could not be read, so nothing was compared with the version data."
		if v.Platform == "" {
			text = "The release of the system could not be read, so nothing was compared with the version data."
		}
		if v.EndOfSupport != "" {
			text += " " + ended
		}
		return text
	case v.State == VersionNone:
		text := "The content has no version data for " + platform + ". Only single detections were checked."
		if v.EndOfSupport != "" {
			text += " " + ended
		}
		return text
	case v.EndOfSupport != "":
		text := ended + " Newer flaws can be missing here."
		if v.State == VersionPartial && v.NotCheckedN > 0 { // and what could not be compared is a gap of its own
			text += " " + strings.ToUpper(v.gap()[:1]) + v.gap()[1:]
		}
		return text
	case v.State == VersionPartial:
		return v.gap()
	}
	return ""
}

// notCompared is the sentence of the scanner that only counts what NotChecked names. A
// report that an older one has written says "row data".
var notCompared = regexp.MustCompile(` installed package\(s\) could not be compared with the (version|row) data$`)

// gap says what the version data leaves open on a system that it covers. A list of
// machines has the state alone, and the page of one has the names and the reasons.
func (v VersionCheck) gap() string {
	const named = 5
	say := "The version data covers this system only in part."
	if v.NotCheckedN > 0 {
		say = Plural(v.NotCheckedN, "installed package", "installed packages") + " could not be compared with the version data"
		var names []string
		for _, n := range v.NotChecked[:min(len(v.NotChecked), named)] {
			names = append(names, n.Package)
		}
		if k := len(names); k > 0 && v.NotCheckedN > k {
			say += ": " + strings.Join(names, ", ") + fmt.Sprintf(" and %d more", v.NotCheckedN-k)
		} else if k > 1 {
			say += ": " + strings.Join(names[:k-1], ", ") + " and " + names[k-1]
		} else if k == 1 {
			say += ": " + names[0]
		}
		say += "."
		if len(v.NotChecked) > 0 {
			say += " About " + v.NotChecked[0].Package + ": " + strings.TrimSuffix(v.NotChecked[0].Reason, ".") + "."
		}
	}
	for _, r := range v.Reasons {
		if !notCompared.MatchString(r) && len(r) > 0 && len(say) < 1200 {
			say += " " + strings.ToUpper(r[:1]) + strings.TrimSuffix(r[1:], ".") + "."
		}
	}
	return say
}

// VersionCheckOf reads it from the entry of a machine in a scan report.
func VersionCheckOf(tr *model.TargetReport, bundles []model.BundleInfo) VersionCheck {
	v := VersionCheck{Files: []string{}, NotChecked: []model.NotChecked{}, Reasons: []string{}}
	if tr == nil || tr.Error != "" {
		return v
	}
	if tr.Transport == model.TransportHTTP {
		v.Web = true
		for _, s := range tr.Incomplete[:min(len(tr.Incomplete), maxVersionReasons)] {
			v.Reasons = append(v.Reasons, Visible(s, 500))
		}
		if len(tr.Incomplete) > 0 {
			if v.State = VersionPartial; tr.DetectionsEvaluated == 0 {
				v.State = VersionUndecided
			}
		}
		return v
	}
	if s := tr.FactsSummary; s != nil && s.OS != nil {
		v.Platform = Visible(strings.TrimSpace(s.OS.ID+" "+s.OS.VersionID), 100)
	}
	d := tr.RowData
	unread := func(u model.UnknownFact) bool { return u.Path == model.UnknownOS || u.Path == model.UnknownPkg }
	switch {
	case slices.ContainsFunc(tr.Unknown, unread):
		v.State = VersionUnread
	case d == nil || len(d.Files) == 0:
		v.State = VersionNone
	default:
		v.State = VersionFull
		v.Files, v.Packages, v.Undetermined, v.WithoutRow = slices.Clone(d.Files), d.Packages, d.CVEsUndetermined, d.CVEsWithoutRow
		for _, b := range bundles {
			if slices.Contains(v.Files, b.Path) && (v.ReadAt.IsZero() || b.FeedTime.Before(v.ReadAt)) {
				v.ReadAt = b.FeedTime
			}
		}
	}
	if d != nil {
		for _, n := range d.NotChecked {
			if n.Package == model.RunningContainers {
				continue // Machine.Containers has them. No version data is about them
			}
			if v.NotCheckedN++; v.NotCheckedN <= MaxNotChecked {
				v.NotChecked = append(v.NotChecked, model.NotChecked{Package: Visible(n.Package, 200), Reason: Visible(n.Reason, 400)})
			}
		}
	}
	open := 0
	for _, s := range tr.Incomplete {
		if s == tr.Containers.Gap() {
			continue
		}
		if open++; open <= maxVersionReasons {
			v.Reasons = append(v.Reasons, Visible(s, 500))
		}
	}
	for i := range tr.Findings {
		// A program or a model without support has a finding of the same kind and says nothing about the system.
		if f := &tr.Findings[i]; f.ID == model.PlatformEOLID {
			v.EndOfSupport = endOfSupport(f)
		}
	}
	// The end of support has a finding and a field of its own. Every other
	// sentence means that something was not compared.
	if v.EndOfSupport != "" {
		open--
	}
	if v.State == VersionFull && (v.NotCheckedN > 0 || open > 0) {
		v.State = VersionPartial
	}
	return v
}

// endOfSupport reads the day from the finding about the release.
func endOfSupport(f *model.Finding) string {
	for _, text := range f.Notes {
		if _, rest, ok := strings.Cut(text, " since "); ok {
			day := rest[:min(len(rest), len(time.DateOnly))]
			if _, err := time.Parse(time.DateOnly, day); err == nil {
				return day
			}
		}
	}
	return "an earlier day"
}

// InstalledPackage is a package of a machine.
type InstalledPackage struct {
	Name    string `json:"n"`
	Version string `json:"v"`
	// Source is the source package under the name that version data uses, ""
	// when the package has the same name.
	Source string `json:"s,omitempty"`
}

// Inventory is what was installed on a machine at its last good scan. The next
// one tells from it whether a new finding is new on the machine or new in the
// data.
type Inventory struct {
	// Kernel is the release of the kernel that ran, "" when it was not asked
	// for.
	Kernel string `json:"k,omitempty"`
	// Packages are sorted by name.
	Packages []InstalledPackage `json:"p"`
}

// OldProgram is a program that runs since before it was updated or removed. The
// package on the disk has the fix, and what runs does not. Only programs that a
// detection asks for are looked at, so an empty list says nothing.
type OldProgram struct {
	// Name is the program, "sshd", or "kernel".
	Name string `json:"name"`
	// Unit is the service that started it, when that is known, and for the
	// kernel the release that runs.
	Unit string `json:"unit,omitempty"`
	// Removed is true when no package of the program is installed any more. It
	// has to be stopped, and no restart helps.
	Removed bool `json:"removed,omitempty"`
}

// WithOldOf adds the programs of an inventory that run since before an update to those that
// detections have found. One whose file is gone without another one in its place is none: there
// was no update, and no restart helps it.
func WithOldOf(list []OldProgram, inv *model.Inventory) []OldProgram {
	if inv == nil {
		return list
	}
	for _, p := range inv.Programs {
		name := Visible(p.Name, 100)
		if !p.Old || p.Gone || len(list) >= MaxOldPrograms || slices.ContainsFunc(list, func(x OldProgram) bool { return x.Name == name }) {
			continue
		}
		x := OldProgram{Name: name}
		if strings.TrimSuffix(p.Unit, ".service") != p.Name {
			x.Unit = Visible(p.Unit, 100)
		}
		list = append(list, x)
	}
	return list
}

// KernelProgram is OldProgram.Name of a kernel that waits for a restart.
const KernelProgram = "kernel"

// MaxOldPrograms bounds the list of a machine.
const MaxOldPrograms = 20

// OldProgramsText says it in a sentence for those that were updated and one for
// those that were removed, "" when there are none.
func OldProgramsText(list []OldProgram) string {
	var updated, removed []OldProgram
	for _, p := range list {
		if p.Removed {
			removed = append(removed, p)
		} else {
			updated = append(updated, p)
		}
	}
	var say []string
	if who, many := programNames(updated); who != "" {
		say = append(say, "An update waits for a restart: "+who+map[bool]string{true: " run", false: " runs"}[many]+" since before it.")
	}
	if who, many := programNames(removed); who != "" {
		say = append(say, "No package of it is installed any more, and it still runs: "+who+". It has the old code until it is stopped.")
		if many {
			say[len(say)-1] = "No package of them is installed any more, and they still run: " + who + ". They have the old code until they are stopped."
		}
	}
	return strings.Join(say, " ")
}

func programNames(list []OldProgram) (text string, many bool) {
	if len(list) == 0 {
		return "", false
	}
	var names []string
	for _, p := range list {
		name := "the kernel " + Visible(p.Unit, 80)
		if p.Name != KernelProgram {
			if name = Visible(p.Name, 60); p.Unit != "" {
				name += " (" + Visible(p.Unit, 80) + ")"
			}
		}
		if name = strings.TrimSpace(name); !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	if k := len(names); k > 3 {
		names = append(names[:3], fmt.Sprintf("%d more", k-3))
	}
	if k := len(names); k > 1 {
		return strings.Join(names[:k-1], ", ") + " and " + names[k-1], true
	}
	return names[0], false
}

// version returns the installed version of a binary package.
func (v *Inventory) version(name string) string {
	if v == nil {
		return ""
	}
	i, ok := slices.BinarySearchFunc(v.Packages, name, func(p InstalledPackage, name string) int { return strings.Compare(p.Name, name) })
	if !ok {
		return ""
	}
	return v.Packages[i].Version
}

// same reports whether a package was installed in the same version before. A
// kernel is the same only when the same one runs.
func (v *Inventory) same(before *Inventory, name string, kernel bool) bool {
	now := v.version(name)
	return now != "" && now == before.version(name) && (!kernel || v.Kernel == before.Kernel)
}

// MaxInstalled is the most installed packages of one update. More make no
// command that a person would copy, and none is then offered.
const MaxInstalled = 60

// builtFrom lists the installed binary packages by source package.
func (v *Inventory) builtFrom() map[string][]string {
	out := map[string][]string{}
	if v == nil {
		return out
	}
	for _, p := range v.Packages {
		source := p.Source
		if source == "" {
			source = p.Name
		}
		out[source] = append(out[source], p.Name)
	}
	return out
}

// InstalledFor returns the installed binary packages behind each update, for
// the fixes of the open findings of a machine. They are what a package manager
// takes, and make the command for the update (decision U18). The key is
// StoredFix.
func (v *Inventory) InstalledFor(fixes []Fix) map[string][]string {
	out := map[string][]string{}
	if v == nil {
		return out
	}
	by := v.builtFrom()
	var sources map[string]string // made when a kernel asks
	for _, f := range fixes {
		if f.Package == "" || f.Ecosystem == model.EcosystemProduct {
			continue // no package manager has it
		}
		names := by[f.Package]
		if f.Ecosystem == model.EcosystemDeb && f.Kernel() {
			if sources == nil {
				sources = make(map[string]string, len(v.Packages))
				for _, p := range v.Packages {
					sources[p.Name] = cmp.Or(p.Source, p.Name)
				}
			}
			if of := kernels.ToUpgrade(f.Package, sources); len(of) > 0 {
				names = of
			}
		}
		if len(names) == 0 && v.version(f.Package) != "" {
			names = []string{f.Package} // a row about a binary package
		}
		if len(names) > 0 && len(names) <= MaxInstalled {
			out[StoredFix(f)] = names
		}
	}
	return out
}

// VersionDataText is a sentence for the machines that the version data does not
// cover, for the overview. Web addresses are in UndecidedText.
func VersionDataText(h MachineHealth) string {
	var parts []string
	for _, x := range []struct {
		n    int
		text string
	}{{h.NoVersionData, "without version data for the system"}, {h.UnreadPackages, "with a package list or a release that could not be read"}, {h.Unsupported, "on a release without security fixes"},
		{h.PartVersionData, "that the version data covers only in part"}} {
		if x.n > 0 {
			parts = append(parts, fmt.Sprintf("%s %s", Plural(x.n, "machine", "machines"), x.text))
		}
	}
	return strings.Join(parts, ", ")
}

// UndecidedText is the same for web addresses whose server did not show every
// detection a version, "" for none.
func UndecidedText(n int) string {
	switch n {
	case 0:
		return ""
	case 1:
		return "1 web address shows no version that every detection could compare, so its flaws are not known."
	}
	return Plural(n, "", "web addresses") + " show no version that every detection could compare, so their flaws are not known."
}

// ContainersOf returns the containers on a machine from its entry in a scan report:
// a count of 0 when the scan has looked and found none, and nil when nobody looked, as
// for a web address.
func ContainersOf(tr *model.TargetReport) *model.Containers {
	if tr == nil || tr.Error != "" || tr.Containers == nil {
		return nil
	}
	c := *tr.Containers
	if c.Unknown = Visible(c.Unknown, 400); c.Engines == nil {
		c.Engines = []model.ContainerEngine{} // a list in JSON
	}
	return &c
}
