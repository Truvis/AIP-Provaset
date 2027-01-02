package core

import (
	"context"
	"encoding/base64"
	"maps"
	"slices"
	"strings"
	"time"

	"provaset/internal/kernels"
	"provaset/internal/model"
)

// FixKind says what ends a finding. The groups of /fixes are kept apart by it.
type FixKind string

const (
	// FixUpdate: a package update with a known version.
	FixUpdate FixKind = "update"
	// FixSubscription: the vendor has a fixed version for customers with a
	// subscription only.
	FixSubscription FixKind = "subscription"
	// FixSetting: there is no fixed version, and a setting ends the exposure.
	FixSetting FixKind = "setting"
	// FixNone: affected, and the vendor has no fixed version.
	FixNone FixKind = "no_fix"
	// FixRelease: the distribution publishes no fixes for the release any
	// more. Only another release ends the finding.
	FixRelease FixKind = "release"
	// FixBuild: the installed build cannot be compared with the data of the
	// release. Somebody else built it, or it is from another release or another
	// module stream. The note of the finding says which.
	FixBuild FixKind = "other_build"
	// FixRestart: the package on the disk has the fix, and a program from
	// before the update still runs. A restart ends the finding.
	FixRestart FixKind = "restart"
	// FixStop: the package is not installed any more, and its program still
	// runs. The finding ends when it was stopped.
	FixStop FixKind = "stop"
	// FixUnread: the installed packages, the release or the version of a program
	// could not be read. Nobody knows whether the flaw can be there at all.
	FixUnread FixKind = "unread"
	// FixDisputed: the detection and the feed name different fixed versions.
	FixDisputed FixKind = "disputed"
	// FixNewer: the vendor names a fix for subscribers of an older version of the
	// software, and says nothing about the newer one that everybody gets.
	FixNewer FixKind = "newer_version"
	// FixLivePatch: a live patch with the fix is installed for the kernel that runs,
	// and whether it is loaded is not known.
	FixLivePatch FixKind = "live_patch"
	// FixUnknown: nobody can say yet. That is so for banners of web servers,
	// for platforms without rows, and for flaws about which a feed has no
	// answer. Only the last kind names a package.
	FixUnknown FixKind = "unknown"
)

// FixKinds returns every kind in the order a page lists them.
func FixKinds() []FixKind {
	return []FixKind{FixUpdate, FixSetting, FixSubscription, FixRestart, FixStop, FixRelease, FixNone, FixBuild, FixNewer, FixLivePatch, FixUnread, FixDisputed, FixUnknown}
}

// Fix names what ends a finding: a package of a distribution release. Findings
// with an equal Fix end together.
type Fix struct {
	Kind      FixKind         `json:"kind"`
	Ecosystem model.Ecosystem `json:"ecosystem,omitempty"`
	Distro    string          `json:"distro,omitempty"`
	Release   string          `json:"release,omitempty"`
	// Package is the package of the version row, which is the source package
	// for most distributions.
	Package string `json:"package,omitempty"`
}

// Kernel reports whether the update is one of the kernel, which counts only
// after a restart.
func (f Fix) Kernel() bool { return kernels.IsSource(f.Ecosystem, f.Package) }

// Service is the name of the paid service that a distribution publishes fixes in
// which not everybody gets, "" when it is not known.
func (f Fix) Service() string {
	if f.Distro == "ubuntu" {
		return "Ubuntu Pro"
	}
	return ""
}

// PaidWords are the texts about a fix that only subscribers get: the state of what
// is installed, where the fix is, what the number of the version says, and the ways
// out.
type PaidWords struct{ State, Where, Number, Do string }

// WordsOfPaid returns them for a finding of the kind FixSubscription.
func WordsOfPaid(f Fix) PaidWords {
	if f.Service() == "" {
		return PaidWords{"Without the fix.", "The vendor has the fix for customers with a subscription only.", "Builds for customers have version numbers of their own, so the installed one can be higher without the fix.",
			"Ask the vendor for a subscription, move to a release that has the fix, remove the package, or accept the risk with a reason and an end date."}
	}
	return PaidWords{"Without the fix.", "The fix is only in " + f.Service() + ".",
		"Ubuntu keeps an archive for everybody and one for subscribers, each with version numbers of its own. The installed build came out for everybody and does not have this fix, also when its number is higher.",
		"Attach this machine to " + f.Service() + " and update it, move to a release whose archive for everybody has the fix, remove or replace the package, or accept the risk with a reason and an end date."}
}

// FixOf reads the Fix from a scanner result: the first value of EndOf.
func FixOf(f *model.Finding, setting bool) Fix {
	fix, _, _, _ := EndOf(f, setting)
	return fix
}

// EndOf reads from a scanner result what ends the finding, with the installed
// package that it is about, its version and the fixed one. setting says that
// the detection names a setting that ends the exposure.
//
// One flaw can sit in several packages, and the finding stays until the last
// one is fixed. So the package that is hardest to fix stands for it: one
// without a fix before one whose fix needs a subscription, and that before an
// ordinary update. Otherwise the list of updates would promise to close
// findings that it does not close. When two ordinary updates are needed, the
// first one stands for the finding, and after it the second.
func EndOf(f *model.Finding, setting bool) (fix Fix, pkg, installed, fixed string) {
	if f == nil {
		return Fix{Kind: FixUnknown}, "", "", ""
	}
	pkg, installed, fixed = f.Package, f.InstalledVersion, f.FixedVersion
	row := f.MatchedRow
	if row == nil && len(f.Affected) > 0 && f.Origin != nil && f.Origin.Row != nil {
		// Rows about programs and libraries outside of packages, Windows and devices name
		// the repaired version in the finding: their files have another form than a Row.
		own := *f.Origin.Row
		own.Fixed = fixed
		row = &own
	}
	if row == nil {
		fix.Kind = FixUnknown
		if f.Origin != nil && f.Origin.Row != nil {
			row = f.Origin.Row
			fix = Fix{Kind: FixUnknown, Ecosystem: row.Ecosystem, Distro: row.Distro, Release: row.Release, Package: row.Package}
		}
		if f.Kind == model.FindingPlatform {
			fix.Kind = FixRelease
		} else if f.Verdict == model.VerdictVersionUnknown && len(f.Notes) > 0 {
			fix.Kind = kindOfNote(f.Notes[0])
		}
		if (fix.Kind == FixRestart || fix.Kind == FixStop) && fixed == "" && row != nil {
			fixed = row.Fixed // there is a fix, and nobody reads that there is none yet
		}
		if fix.Loose() {
			fix.Package = pkg // so that OpenSSH and nginx of which nobody knows more are two things
		}
		return fix, pkg, installed, fixed
	}
	fix = Fix{Kind: FixNone, Ecosystem: row.Ecosystem, Distro: row.Distro, Release: row.Release, Package: row.Package}
	if row.Fixed != "" {
		fix.Kind = FixUpdate
	}
	// The next kernel is there, and it has the fix. Another update brings nothing.
	if len(f.Affected) < 2 && fix.Kernel() && slices.ContainsFunc(f.Notes, func(n string) bool { return strings.HasPrefix(n, kernels.FixedAndWaits) }) {
		fix.Kind = FixRestart
		return fix, pkg, installed, fixed
	}
	hard := func(k FixKind) int { return slices.Index([]FixKind{FixUpdate, FixSubscription, FixNone}, k) }
	for i, a := range f.Affected {
		kind := FixUpdate
		switch {
		case a.FixedVersion == "":
			kind = FixNone
		case a.Subscription != "":
			kind = FixSubscription
		}
		switch {
		case i == 0:
			fix.Kind = kind
		case hard(kind) > hard(fix.Kind):
			fix.Kind, fix.Package = kind, a.Source
			if a.Ecosystem != "" {
				fix.Ecosystem = a.Ecosystem
			}
			pkg, installed, fixed = a.Package, a.InstalledVersion, a.FixedVersion
		}
	}
	if fix.Kind == FixNone && setting {
		fix.Kind = FixSetting
	}
	return fix, pkg, installed, fixed
}

// EndedWords are the texts about something that gets no security fixes any more: what
// it is called in the chain of checks, what is so there, the verdict in one sentence,
// and what stands where the update would.
type EndedWords struct{ Name, Text, Answer, Lead, Do string }

// EndedSupport reports whether an id is that of the finding about something that gets no
// security fixes any more. It is no flaw with a number.
func EndedSupport(id string) bool {
	return id == model.PlatformEOLID || id == model.ModelEOLID || strings.HasPrefix(id, model.ProgramEOLID+"-")
}

// WordsOfEnded returns them for a finding of the kind FixRelease. id tells a release from
// a model of a device and from a program.
func WordsOfEnded(id string) EndedWords {
	if id == model.PlatformEOLID || id == "" {
		return EndedWords{"Release", "It gets no security fixes for everybody any more.",
			"The public support of this release has ended. New flaws in it get no fix for everybody, and the version data does not name all of them.",
			"This release gets no security fixes for everybody any more.", "Move to a release that still gets them, or accept the risk with a reason and an end date."}
	}
	what := "program"
	if id == model.ModelEOLID {
		what = "device"
	}
	return EndedWords{"Support", "Its maker publishes no repairs any more.",
		"The support of this " + what + " has ended. New flaws in it get no fix, and the version data does not name all of them.",
		"This " + what + " gets no security fixes any more.", "Replace it, remove it, or accept the risk with a reason and an end date."}
}

// kindOfNote reads from the first note of a finding with an unknown version what
// would end it. The scanner has sentences for that and no words. These are the
// ones that are about something else than the installed build, and a test holds
// them against the scanner.
func kindOfNote(note string) FixKind {
	switch {
	case strings.Contains(note, " is installed and no row covers "), strings.Contains(note, ", and no row covers that package on "),
		strings.HasPrefix(note, "the feed names ") && strings.Contains(note, " has no answer about "):
		return FixUnknown
	case strings.Contains(note, " still runs from a program file of before the update"):
		return FixRestart
	case strings.HasPrefix(note, "the package is not installed any more, and "), strings.HasPrefix(note, "no package of it is installed, and "):
		return FixStop
	case note == "the rows could not be decided because facts are unknown":
		return FixUnread
	case strings.HasPrefix(note, "the detection says that ") && strings.Contains(note, "One of the two is outdated"):
		return FixDisputed
	case strings.Contains(note, " does not carry the mark of Ubuntu Pro, and the fixed version of "):
		return FixNewer
	case strings.HasPrefix(note, "a live patch with the fix is installed "):
		return FixLivePatch
	case strings.Contains(note, "the data of Provaset "), strings.Contains(note, ": the maker names no repaired version for this branch"):
		return FixUnknown // a program, a system or a device: its build is no stranger, the data is silent (internal/makers)
	}
	return FixBuild
}

// OfOlderRelease reports whether a finding is about a package that the machine kept
// from the release before. Its note has the sentence of the scanner (rows.KeptNote).
func OfOlderRelease(f *model.Finding) bool {
	return f != nil && slices.ContainsFunc(f.Notes, func(n string) bool {
		return strings.Contains(n, " and was kept. The row is about the packages of the release of the host")
	})
}

// UnknownWords say why a version cannot be judged: State and Text in the chain of
// checks, Lead and Do where the update would stand.
type UnknownWords struct{ State, Text, Lead, Do string }

// WordsOfUnknown returns them for a finding with the verdict version_unknown.
func WordsOfUnknown(f Fix) UnknownWords {
	switch {
	case f.Kind == FixRestart && f.Kernel():
		return UnknownWords{"Has the fix on the disk only.", "The kernel that runs is older.", "The update is installed. Restart the machine.", "The finding closes when a scan has seen the new kernel run."}
	case f.Kind == FixRestart:
		return UnknownWords{"Has the fix on the disk only.", "What runs is older.", "The update is installed. Restart what runs since before it.", "The finding closes when a scan has seen the new program run."}
	case f.Kind == FixStop:
		return UnknownWords{"Not installed, and still runs.", "The package is gone, and its program still runs with the old code.", "The package was removed, and the old program still runs. Stop it.", "The finding closes when a scan no longer sees it run. If somebody built this program, ask them whether it has the fix."}
	case f.Kind == FixUnread:
		return UnknownWords{"Not read.", "What is installed could not be read.", "It is not known whether this is installed.", "The page about the access to this machine says what could not be read and how to change that. Install nothing because of this finding."}
	case f.Kind == FixDisputed:
		return UnknownWords{"Not decided.", "The detection and the feed name different fixed versions.", "Two sources disagree about the fixed version.", "Install the newest version that the vendor has. New detection content settles it."}
	case f.Kind == FixBuild:
		return UnknownWords{"Cannot be compared.", "The installed build is another one than the vendor data is for.", "Another build is installed than the vendor data is for.", "Ask who built it whether it has the fix, or install the package of this release."}
	case f.Kind == FixNewer:
		return UnknownWords{"Not in the data yet.", "The vendor names a fix of an older version only.", "This version is newer than what the vendor data is about.",
			"The vendor names a fix for subscribers of an older version. The installed one is newer and comes from the archive for everybody. Newer version data can settle it. There is nothing to install because of this finding."}
	case f.Kind == FixLivePatch:
		return UnknownWords{"Patched while it runs, perhaps.", "A live patch with the fix is installed.", "Look whether the live patch is loaded.", "On the machine, \"kpatch list\" says which patches are loaded. The next kernel with the fix and a restart end this finding for good."}
	case f.Kind == FixUnknown && !f.Loose() && f.Release == model.ReleaseAll:
		return UnknownWords{"Not in the data.", "The data has no statement about this version.", "Nothing is known about this version.",
			"Makers often say nothing about an older branch. Move to a version that the maker still looks after, ask him, or accept the risk with a reason and an end date."}
	case f.Kind == FixUnknown && !f.Loose():
		return UnknownWords{"Not decided.", "The vendor names the flaw and has no answer yet.", "The vendor has not decided yet.", "Ask the vendor, or accept the risk with a reason and an end date."}
	}
	return UnknownWords{"Cannot be compared.", "No vendor data fits this build.", "No fixed version is known for this release.", "Ask the vendor, or accept the risk with a reason and an end date."}
}

// Key identifies the group in a URL.
func (f Fix) Key() string { return base64.RawURLEncoding.EncodeToString([]byte(f.join())) }

// join is the group as the store keeps it. No part can hold the separator:
// it is replaced, so that two groups never get one key by accident.
func (f Fix) join() string {
	parts := []string{string(f.Kind), string(f.Ecosystem), f.Distro, f.Release, f.Package}
	for i, p := range parts {
		parts[i] = strings.ReplaceAll(p, "|", "/")
	}
	return strings.Join(parts, "|")
}

// StoredFix is the text under which the store keeps a Fix, FixFromStored reads
// it back.
func StoredFix(f Fix) string { return f.join() }

// FixFromStored is the inverse of StoredFix.
func FixFromStored(s string) (Fix, bool) {
	p := strings.Split(s, "|")
	if len(p) != 5 {
		return Fix{}, false
	}
	return Fix{Kind: FixKind(p[0]), Ecosystem: model.Ecosystem(p[1]), Distro: p[2], Release: p[3], Package: p[4]}, true
}

// ParseFixKey reads a key from a URL.
func ParseFixKey(key string) (Fix, error) {
	data, err := base64.RawURLEncoding.DecodeString(key)
	fix, ok := FixFromStored(string(data))
	if err != nil || !ok || len(data) > 1024 {
		return Fix{}, NotFoundf("There is no such group of findings.")
	}
	return fix, nil
}

// FixGroup is one row of /fixes: the findings that one update ends.
type FixGroup struct {
	Key string `json:"key"`
	Fix
	// FixedVersion is the lowest version that ends all of them: the highest
	// one among their fixed versions. It is "" when they cannot be compared,
	// and Versions then lists them.
	FixedVersion string   `json:"fixed_version,omitempty"`
	Versions     []string `json:"versions,omitempty"`
	Machines     int      `json:"machines"`
	// Findings is how many the update closes, Detections how many different
	// ones, Exposed how many of the findings are exposed and ByVersion how
	// many of them by version alone. No finding is in both.
	Findings   int  `json:"findings"`
	Detections int  `json:"detections"`
	Exposed    int  `json:"exposed"`
	ByVersion  int  `json:"by_version"`
	KEV        bool `json:"kev"`
	// Attacks is the most urgent of the four answers for the flaws of the group:
	// used, exploit code public, not known, no report found. KEV is true when it is
	// the first one.
	Attacks  Attack      `json:"attacks"`
	Priority model.Level `json:"priority"`
	// Restart is what has to start again before the update counts. Only an update
	// has one.
	Restart *Restart `json:"restart,omitempty"`
	// Unread is true when only detections that no person has read name this update. Beyond is how
	// many flaws only such a detection names and calls repaired in a later version than the one
	// that somebody else names: the update does not close them.
	Unread bool `json:"unread,omitempty"`
	Beyond int  `json:"beyond,omitempty"`
	// DueAt is the earliest target date in the group.
	DueAt time.Time `json:"due_at,omitzero"`
	// Owners are the owners of its machines, the one with the most first.
	Owners []OwnerCount `json:"owners,omitempty"`
	// Names are the first machines by name, at most MaxFixNames. They are set
	// only when the filter names one owner: a team wants to see where its work
	// is.
	Names []MachineRef `json:"machine_names,omitempty"`
	// Installed are the installed binary packages that are built from Package
	// on its machines, for the command that updates them. Only Findings.Fix
	// sets it. Empty when it is not known, and no command is then shown.
	Installed []string `json:"installed,omitempty"`
	// Care says who takes care of it on these machines. Only Findings.Fixes and
	// Findings.Fix set it.
	Care *FixCare `json:"care,omitempty"`
	// InUse says what of it is in use. Only InUse.ToFix sets it.
	InUse *FixUse `json:"in_use,omitempty"`
}

// FixCare is how far open tasks take care of an update, on the machines that a list or a
// page is about. A task for 2 of 48 machines is not the task for all, and a task about
// machines of others is none for these.
type FixCare struct {
	// Task is the open task with the most of the machines. InTask is how many of them an
	// open task has, Waiting those of them that were reported as installed and wait for a
	// scan. The others have nobody.
	Task    *TaskRef `json:"task,omitempty"`
	InTask  int      `json:"machines_in_task"`
	Waiting int      `json:"machines_waiting"`
	// Whole is true when Task has every machine and none beside them. Only then is a button
	// for the task a button for what the row shows.
	Whole bool `json:"whole_task"`
}

// careOf finds the care for some groups of fixes of a filter, by their key.
func careOf(ctx context.Context, r Reader, f FindingFilter, groups []FixGroup) (map[string]FixCare, error) {
	out := make(map[string]FixCare, len(groups))
	keys := make([]string, len(groups))
	for i, g := range groups {
		keys[i] = g.Key
	}
	open, err := r.TasksOfFixes(ctx, keys)
	if err != nil || len(open) == 0 {
		return out, err
	}
	ids := make([]string, len(open))
	for i, t := range open {
		ids[i] = t.ID
	}
	places, err := r.TaskPlaces(ctx, ids)
	if err != nil {
		return nil, err
	}
	// Which of the machines of the tasks are machines of the filter that need the fix.
	on, busy := map[string][]TaskPlace{}, map[string]bool{}
	for _, p := range places {
		if p.Left {
			on[p.TaskID], busy[p.MachineID] = append(on[p.TaskID], p), true
		}
	}
	narrow := f
	narrow.Fixes, narrow.Machines = []string{}, slices.Collect(maps.Keys(busy))
	if len(f.Machines) > 0 {
		narrow.Machines = slices.DeleteFunc(slices.Clone(f.Machines), func(id string) bool { return !busy[id] })
	}
	for _, t := range open {
		narrow.Fixes = append(narrow.Fixes, t.Fix.WorkedKeys()...)
	}
	needs := map[[2]string]bool{}
	if len(narrow.Machines) > 0 {
		cells, err := r.GroupCells(ctx, narrow, ByFix, ByMachine)
		if err != nil {
			return nil, err
		}
		for _, c := range cells {
			needs[[2]string{c.Key, c.Sub}] = needs[[2]string{c.Key, c.Sub}] || c.N > 0
		}
	}
	for _, g := range groups {
		care, cared, waiting, most := FixCare{}, map[string]bool{}, map[string]bool{}, 0
		for _, t := range open {
			if t.FixKey != g.Key || !t.State.Open() {
				continue
			}
			here := 0
			for _, p := range on[t.ID] {
				if needs[[2]string{g.Key, p.MachineID}] {
					here++
					if cared[p.MachineID] = true; t.State == TaskWaiting {
						waiting[p.MachineID] = true
					}
				}
			}
			if here > most {
				ref := t.Ref()
				most, care.Task, care.Whole = here, &ref, here == len(on[t.ID]) && here >= g.Machines
			}
		}
		care.InTask, care.Waiting = len(cared), len(waiting)
		out[g.Key] = care
	}
	return out, nil
}

// FixCounts are numbers about the groups of a filter.
type FixCounts struct {
	// Groups is how many there are, ByVersion how many of them have findings
	// by version alone, and Versions the number of these findings.
	Groups, ByVersion, Versions int
}

// MaxFixNames is the most machines that a group names.
const MaxFixNames = 12

// WithoutUpdate is what the page of the updates has below them.
type WithoutUpdate struct {
	// Findings is the number of findings that no update closes today, Groups
	// are these findings by package, system and reason, the largest group
	// first, at most MaxWithoutUpdate.
	Findings int           `json:"findings"`
	Groups   []UnfixedPart `json:"groups"`
	// More is true when there are more groups.
	More bool `json:"more"`
	// Settings are the settings that end an exposure until the update is
	// installed, one for each mitigation of a detection with exposed findings.
	Settings []SettingFix `json:"settings"`
}

// MaxWithoutUpdate is the most groups of WithoutUpdate.
const MaxWithoutUpdate = 200

// UnfixedPart are findings of one package on one system that no update ends.
type UnfixedPart struct {
	// Package is the source package, as in the list of the updates, and Key the
	// group of findings that it is. Key is "" where only the installed package
	// is known.
	Package string     `json:"package"`
	Key     string     `json:"key,omitempty"`
	System  string     `json:"system"`
	Why     WhyUnfixed `json:"why"`
	// Machine is set when all of them are on one machine.
	Machine  *MachineRef `json:"machine,omitempty"`
	Machines int         `json:"machines"`
	Findings int         `json:"findings"`
}

// WhyUnfixed says why no update ends a finding.
type WhyUnfixed string

const (
	// UnfixedNoData: no row of version data covers the release.
	UnfixedNoData WhyUnfixed = "no_vendor_data"
	// UnfixedBuild: the installed build cannot be compared with the data.
	UnfixedBuild WhyUnfixed = "other_build"
	// UnfixedRestart: a program from before the update still runs.
	UnfixedRestart WhyUnfixed = "restart"
	// UnfixedStop: the package is gone and its program still runs.
	UnfixedStop WhyUnfixed = "stop"
	// UnfixedUnread: what is installed could not be read.
	UnfixedUnread WhyUnfixed = "unread"
	// UnfixedDisputed: two sources name different fixed versions.
	UnfixedDisputed WhyUnfixed = "disputed"
	// UnfixedNewer: the installed version is newer than what the vendor names a fix
	// for.
	UnfixedNewer WhyUnfixed = "newer_version"
	// UnfixedLivePatch: a live patch is installed, and perhaps not loaded.
	UnfixedLivePatch WhyUnfixed = "live_patch"
	// UnfixedUndecided: the vendor names the flaw and has no answer yet.
	UnfixedUndecided WhyUnfixed = "undecided"
	// UnfixedRelease: the release gets no fixes any more.
	UnfixedRelease WhyUnfixed = "release"
	// UnfixedBanner: only the banner of a web server was read.
	UnfixedBanner WhyUnfixed = "banner_only"
	// UnfixedNoFix: the vendor has no fixed version.
	UnfixedNoFix WhyUnfixed = "no_fix"
	// UnfixedSetting: the vendor has none, and a setting ends the exposure.
	UnfixedSetting WhyUnfixed = "setting"
	// UnfixedSubscription: the fixed version is for customers with a
	// subscription.
	UnfixedSubscription WhyUnfixed = "subscription"
)

// WhyUnfixedOf reads the reason from a finding. ok is false for a finding that
// an update ends.
func WhyUnfixedOf(f Finding) (why WhyUnfixed, ok bool) {
	switch {
	case f.Fix.Kind == FixUpdate:
		return "", false
	case f.Verdict == model.VerdictPotential:
		return UnfixedBanner, true
	case f.Fix.Kind == FixNone:
		return UnfixedNoFix, true
	case f.Fix.Kind == FixSetting:
		return UnfixedSetting, true
	case f.Fix.Kind == FixSubscription:
		return UnfixedSubscription, true
	case f.Fix.Kind == FixRelease:
		return UnfixedRelease, true
	case f.Fix.Kind == FixBuild:
		return UnfixedBuild, true
	case f.Fix.Kind == FixRestart:
		return UnfixedRestart, true
	case f.Fix.Kind == FixStop:
		return UnfixedStop, true
	case f.Fix.Kind == FixUnread:
		return UnfixedUnread, true
	case f.Fix.Kind == FixDisputed:
		return UnfixedDisputed, true
	case f.Fix.Kind == FixNewer:
		return UnfixedNewer, true
	case f.Fix.Kind == FixLivePatch:
		return UnfixedLivePatch, true
	case !f.Fix.Loose(): // only a feed that has no answer names a release
		return UnfixedUndecided, true
	}
	return UnfixedNoData, true
}

// WhyNoVersion says in two or three words why a finding has no fixed version,
// for the cell of a table where the version would stand.
func WhyNoVersion(f Finding) string {
	switch why, _ := WhyUnfixedOf(f); why {
	case UnfixedBanner:
		return "Only a banner"
	case UnfixedNoFix, UnfixedSetting:
		return "No fix yet"
	case UnfixedSubscription:
		if s := f.Fix.Service(); s != "" {
			return "Only in " + s
		}
		return "Needs a subscription"
	case UnfixedNewer:
		return "Not in the data yet"
	case UnfixedLivePatch:
		return "Live patch installed"
	case UnfixedRelease:
		return "Public support ended"
	case UnfixedBuild:
		return "Cannot be compared"
	case UnfixedRestart:
		return "Needs a restart"
	case UnfixedStop:
		return "Has to be stopped"
	case UnfixedUnread:
		return "Not read"
	case UnfixedDisputed:
		return "Sources disagree"
	case UnfixedUndecided:
		return "Not decided yet"
	}
	return "No vendor data"
}

// SettingFix is a setting that ends an exposure.
type SettingFix struct {
	DetectionID string `json:"detection_id"`
	Title       string `json:"title"`
	// Description is what the detection says about the mitigation.
	Description string `json:"description"`
	// Setting, File and SideEffect are the short texts of the detection, such
	// as "LoginGraceTime 0" in "/etc/ssh/sshd_config". They are empty when it
	// has none. The page then shows the description.
	Setting    string `json:"setting,omitempty"`
	File       string `json:"file,omitempty"`
	SideEffect string `json:"side_effect,omitempty"`
	// Exposed is the number of findings that it would take the exposure from.
	Exposed int `json:"exposed"`
	// OnDisk are more exposed findings, on mounted disks. A scan reads the setting there,
	// and it cannot see whether a second server runs without it, so the finding stays
	// exposed.
	OnDisk int `json:"on_disk,omitempty"`
	// Automatic is true when a program has made the detection and no person has read it.
	// The other texts are empty then: what it wants to have changed stands on its page, below
	// the words that nobody has read it.
	Automatic bool `json:"automatic,omitempty"`
}

// needsInstances reports whether an answer about a mitigation needs the list of what runs.
func needsInstances(m model.Mitigation) bool { return strings.Contains(m.Expr, "_instance(") }

// SettingOf describes a mitigation of a detection. The number of findings is
// for the caller.
func SettingOf(det *model.Detection, m model.Mitigation) SettingFix {
	return SettingFix{DetectionID: det.ID, Title: det.Title, Description: m.Description, Setting: m.Setting, File: m.File, SideEffect: m.SideEffect}
}

// UnreadSetting stands for the settings of a detection that no person has read.
func UnreadSetting(id string) SettingFix { return SettingFix{DetectionID: id, Automatic: true} }

// Words is a setting in one text: what to write and where, and what it costs.
// Without the short texts it is the description.
func (s SettingFix) Words() string {
	if s.Automatic {
		return AutomaticDetection + ". The check names a setting. Read its page, and the pages of the maker, before anybody changes something."
	}
	if s.Setting == "" {
		return s.Description
	}
	text := s.Setting
	if s.File != "" {
		text += " in " + s.File
	}
	return strings.TrimSpace(text + ". " + s.SideEffect)
}

// Gone are findings that left the open list without a fix.
type Gone struct {
	Items []GoneFinding `json:"items"`
	// More is true when there are more than MaxGone.
	More bool `json:"more"`
}

// MaxGone is the most findings of Gone.
const MaxGone = 200

// GoneFinding is one of them. The findings that left with one machine are one
// entry: N says how many there were, and Finding is the most urgent one.
type GoneFinding struct {
	Finding Finding   `json:"finding"`
	N       int       `json:"n"`
	At      time.Time `json:"at"`
	// Why is SpanMachineRemoved, SpanRetired or a Resolution such as
	// "package_gone".
	Why SpanEnd `json:"why"`
}

// Platform is the release that a fix is for, "debian 12". It is "" for a
// product that no distribution ships and for a finding without a version row.
func (f Fix) Platform() string { return strings.TrimSpace(f.Distro + " " + f.Release) }

// Highest returns the version that ends every finding of a group. ok is false
// when two of the versions cannot be compared.
func Highest(eco model.Ecosystem, versions []string, compare model.CompareFunc) (string, bool) {
	if len(versions) == 0 || compare == nil && len(versions) > 1 {
		return "", false
	}
	best := versions[0]
	for _, v := range versions[1:] {
		c, err := compare(eco.Scheme(), v, best)
		if err != nil {
			return "", false
		}
		if c > 0 {
			best = v
		}
	}
	return best, true
}

// FixVersions are the versions that end the findings of one update, by who names them: a maker or a
// check that a person has read, or only checks that nobody has read. What these say counts as long
// as nobody else names a version, and never in place of it.
type FixVersions struct {
	read   []string
	unread map[string]int // and how many flaws each of them ends
	other  bool           // a finding that not only such a check has made
}

// Add takes the version of one or more findings, "" when there is none. flaws is their number
// without doubles. It counts only for an unread one.
func (v *FixVersions) Add(version string, unread bool, flaws int) {
	if !unread {
		if v.other = true; version != "" {
			v.read = append(v.read, version)
		}
		return
	}
	if v.unread == nil {
		v.unread = map[string]int{}
	}
	v.unread[version] += flaws
}

// AddAll takes what another one has: a thing to fix can have several parts.
func (v *FixVersions) AddAll(of *FixVersions) {
	v.read, v.other = append(v.read, of.read...), v.other || of.other
	for version, flaws := range of.unread {
		v.Add(version, true, flaws)
	}
}

// FixReach is what an update has to reach. Version is the highest, and when the versions cannot be
// compared it is "" and Versions has them. Unread and Beyond are those of FixGroup, and Later the
// versions behind Beyond.
type FixReach struct {
	Version  string
	Versions []string
	Unread   bool
	Beyond   int
	Later    []string
}

func (v *FixVersions) Reach(eco model.Ecosystem, compare model.CompareFunc) (r FixReach) {
	highest := func(list []string) {
		slices.Sort(list)
		list = slices.Compact(list)
		var ok bool
		if r.Version, ok = Highest(eco, list, compare); !ok {
			r.Versions = list
		}
	}
	if len(v.read) == 0 {
		named := slices.DeleteFunc(slices.Collect(maps.Keys(v.unread)), func(s string) bool { return s == "" })
		highest(named)
		r.Unread = len(named) > 0 || len(v.unread) > 0 && !v.other
		return r
	}
	highest(slices.Clone(v.read))
	for version, flaws := range v.unread {
		if version == "" || slices.Contains(v.read, version) {
			continue
		}
		if best, ok := Highest(eco, []string{version, r.Version}, compare); r.Version == "" || !ok || best != r.Version {
			r.Beyond, r.Later = r.Beyond+flaws, append(r.Later, version)
		}
	}
	return r
}

// FixSystem names the system of a fix for people: "Debian 12". It is "" for a
// product that no distribution ships.
func FixSystem(f Fix) string {
	names := map[string]string{"debian": "Debian", "ubuntu": "Ubuntu", "rhel": "RHEL", "rocky": "Rocky Linux", "almalinux": "AlmaLinux", "almalinux-kitten": "AlmaLinux Kitten", "alpine": "Alpine", "centos": "CentOS", "ol": "Oracle Linux", "amzn": "Amazon Linux",
		"fedora": "Fedora", "sles": "SLES", "sles_sap": "SLES for SAP", "sled": "SLED", "sl-micro": "SL Micro", "sle-micro": "SLE Micro", "opensuse-leap": "openSUSE Leap", "opensuse-tumbleweed": "openSUSE Tumbleweed",
		"azurelinux": "Azure Linux", "mariner": "Azure Linux"}
	name, ok := names[f.Distro]
	if f.Release == model.ReleaseAll {
		return name
	}
	if !ok {
		name = Visible(f.Distro, 40)
	}
	return strings.TrimSpace(name + " " + Visible(f.Release, 20))
}

// UpdateOf is the command that installs an update on machines with the given
// packages, and what a person has to know about it. Both can be "". A kernel of
// Debian and Ubuntu needs more than an upgrade of what is installed: see
// kernels.ToUpgrade.
func UpdateOf(f Fix, installed []string) (command, note string) {
	if f.Ecosystem != model.EcosystemDeb || !slices.ContainsFunc(installed, kernels.Named) {
		return UpdateCommand(f.Ecosystem, f.Distro, f.Release, installed), ""
	}
	var bring []string
	add := ""
	for _, name := range installed {
		if kernels.Brings(name) {
			bring = append(bring, name)
		} else if add == "" && kernels.Named(name) {
			add = kernels.Missing(f.Distro, f.Release, f.Package, name, installed)
		}
	}
	if !packageName(add) {
		add = ""
	}
	const none = "No installed package brings new kernels here. An update leaves this kernel as it is, because the next one has another package name."
	switch {
	case len(bring) > 0 && add != "":
		return UpdateCommand(f.Ecosystem, f.Distro, f.Release, bring), "On a machine without any of these packages an update finds no newer kernel. Install " + add + " there."
	case len(bring) > 0:
		return UpdateCommand(f.Ecosystem, f.Distro, f.Release, bring), "On a machine without any of these packages an update finds no newer kernel."
	case add != "":
		return "sudo apt-get update && sudo apt-get install " + add, none + " This command installs " + add + ", which does."
	}
	return "", none + " Install the package that depends on the newest kernel of this kind."
}

// ToUpgrade are those of the installed packages of an update that an upgrade moves
// to the fix, for a command that has several updates in it. A kernel of Debian and
// Ubuntu is not one of them: its next version has another package name.
func ToUpgrade(f Fix, installed []string) []string {
	if f.Ecosystem != model.EcosystemDeb || !slices.ContainsFunc(installed, kernels.Named) {
		return installed
	}
	return slices.DeleteFunc(slices.Clone(installed), func(name string) bool { return !kernels.Brings(name) })
}

// UpdateCommand is the command that installs the newest version of the given
// binary packages on a machine, for a person to copy (decision U18). It is
// made of names that the console knows the form of, and never of text from
// content. It is "" when a name looks odd or when the system is not known.
// Provaset never runs it.
func UpdateCommand(eco model.Ecosystem, distro, release string, packages []string) string {
	if len(packages) == 0 {
		return ""
	}
	for _, p := range packages {
		if !packageName(p) {
			return ""
		}
	}
	names := strings.Join(packages, " ")
	major, _, _ := strings.Cut(release, ".")
	switch eco {
	case model.EcosystemDeb:
		return "sudo apt-get update && sudo apt-get install --only-upgrade " + names
	case model.EcosystemRPM:
		switch {
		case distro == "sl-micro" || distro == "sle-micro":
			return "sudo transactional-update pkg update " + names
		case distro == "sles" || distro == "sles_sap" || distro == "sled" || strings.HasPrefix(distro, "opensuse"):
			return "sudo zypper update " + names
		case distro == "azurelinux" || distro == "mariner":
			return "sudo tdnf update " + names
		case major == "7" || distro == "amzn" && major == "2":
			return "sudo yum update " + names
		}
		return "sudo dnf upgrade " + names
	case model.EcosystemAPK:
		return "apk upgrade " + names
	}
	return ""
}

// packageName accepts the names that dpkg, rpm and apk have: letters, digits
// and + . _ -, with a letter or a digit first. Nothing of that means anything
// to a shell.
func packageName(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		alnum := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
		if !alnum && (i == 0 || !strings.ContainsRune("+._-", rune(c))) {
			return false
		}
	}
	return true
}

// ReadCommand gives an account read access to one file, for a fact that could
// not be read. It is "" for a path that is not a plain absolute one.
func ReadCommand(account, path string) string {
	if !packageName(account) || !strings.HasPrefix(path, "/") || len(path) > 1024 || Visible(path, 0) != path {
		return ""
	}
	for _, c := range path {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("/._-+@", c)) {
			path = "'" + strings.ReplaceAll(path, "'", `'\''`) + "'"
			break
		}
	}
	return "sudo setfacl -m u:" + account + ":r " + path
}
