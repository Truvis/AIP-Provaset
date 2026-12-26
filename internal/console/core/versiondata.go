package core

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"provaset/internal/model"
)

// VersionState says how far the version data of the feeds could answer for a
// machine at its last good scan. An empty list of findings means something
// only in state VersionFull.
type VersionState string

const (
	// VersionUnused: nothing was compared, because the machine was not scanned
	// yet or is a web address, which has no list of packages.
	VersionUnused VersionState = ""
	// VersionFull: every installed package was compared with a feed that was
	// read in full.
	VersionFull VersionState = "full"
	// VersionPartial: some packages or some flaws could not be compared.
	VersionPartial VersionState = "partial"
	// VersionNone: the content has no version data for the release. Only
	// detections with a file of their own looked at the machine.
	VersionNone VersionState = "none"
)

// VersionStates returns the states that a filter can ask for.
func VersionStates() []VersionState {
	return []VersionState{VersionFull, VersionPartial, VersionNone}
}

// Valid reports whether the state is one that a filter can ask for.
func (s VersionState) Valid() bool { return slices.Contains(VersionStates(), s) }

// Open reports whether something was left without an answer. A machine in such
// a state is never shown as one without problems.
func (s VersionState) Open() bool { return s == VersionPartial || s == VersionNone }

// VersionCheck is what the version data said about a machine as a whole.
type VersionCheck struct {
	State VersionState `json:"state"`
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
	if platform == "" {
		platform = "this system"
	}
	switch {
	case v.State == VersionNone:
		text := "The content has no version data for " + platform + ". Only single detections were checked."
		if v.EndOfSupport != "" {
			text += " It has had no security fixes since " + v.EndOfSupport + "."
		}
		return text
	case v.EndOfSupport != "":
		return "There have been no security fixes for " + platform + " since " + v.EndOfSupport + ". Later flaws are often not in the feeds."
	case v.State == VersionPartial && v.NotCheckedN > 0:
		return Plural(v.NotCheckedN, "installed package", "installed packages") + " could not be compared with the version data."
	case v.State == VersionPartial:
		return "The version data covers this system only in part."
	}
	return ""
}

// VersionCheckOf reads it from the entry of a machine in a scan report.
func VersionCheckOf(tr *model.TargetReport, bundles []model.BundleInfo) VersionCheck {
	v := VersionCheck{Files: []string{}, NotChecked: []model.NotChecked{}, Reasons: []string{}}
	if tr == nil || tr.Error != "" || tr.Transport == model.TransportHTTP {
		return v
	}
	if s := tr.FactsSummary; s != nil && s.OS != nil {
		v.Platform = Visible(strings.TrimSpace(s.OS.ID+" "+s.OS.VersionID), 100)
	}
	d := tr.RowData
	if d == nil || len(d.Files) == 0 {
		v.State = VersionNone
	} else {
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
		if f := &tr.Findings[i]; f.Kind == model.FindingPlatform {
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
	if _, day, ok := strings.Cut(f.Title, " since "); ok {
		if _, err := time.Parse(time.DateOnly, day); err == nil {
			return day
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
}

// KernelProgram is OldProgram.Name of a kernel that waits for a restart.
const KernelProgram = "kernel"

// MaxOldPrograms bounds the list of a machine.
const MaxOldPrograms = 20

// OldProgramsText says it in one sentence, "" when nothing waits.
func OldProgramsText(list []OldProgram) string {
	if len(list) == 0 {
		return ""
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
		return "An update waits for a restart: " + strings.Join(names[:k-1], ", ") + " and " + names[k-1] + " run since before it."
	}
	return "An update waits for a restart: " + names[0] + " runs since before it."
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
	for _, f := range fixes {
		if f.Package == "" || f.Ecosystem == model.EcosystemProduct {
			continue // no package manager has it
		}
		names := by[f.Package]
		if len(names) == 0 && v.version(f.Package) != "" {
			names = []string{f.Package} // a row about a binary package
		}
		if len(names) > 0 && len(names) <= MaxInstalled {
			out[StoredFix(f)] = names
		}
	}
	return out
}

// VersionDataText is a sentence for a number of machines that the version data
// does not cover, for the overview.
func VersionDataText(none, partial, ended int) string {
	var parts []string
	for _, x := range []struct {
		n    int
		text string
	}{{none, "without version data for the system"}, {ended, "on a release without security fixes"}, {partial, "with packages that could not be compared"}} {
		if x.n > 0 {
			parts = append(parts, fmt.Sprintf("%s %s", Plural(x.n, "machine", "machines"), x.text))
		}
	}
	return strings.Join(parts, ", ")
}

// ContainersOf returns the containers on a machine from its entry in a scan report,
// nil when the scan has found none.
func ContainersOf(tr *model.TargetReport) *model.Containers {
	if tr == nil || tr.Error != "" || !tr.Containers.Open() {
		return nil
	}
	c := *tr.Containers
	c.Unknown = Visible(c.Unknown, 400)
	return &c
}

// ContainersText says of a number of machines that containers run there, or that
// nobody knows, for the overview. "" when there is none.
func ContainersText(running, unknown int) string {
	var parts []string
	if running > 0 {
		parts = append(parts, "Containers run on "+Plural(running, "machine", "machines")+", and their software was not checked.")
	}
	if unknown > 0 {
		parts = append(parts, "On "+Plural(unknown, "machine", "machines")+" it is not known whether containers run.")
	}
	return strings.Join(parts, " ")
}
