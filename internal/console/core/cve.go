package core

import (
	"cmp"
	"slices"
	"strconv"
	"strings"
	"time"

	"provaset/internal/kernels"
	"provaset/internal/model"
)

// Flaw is what the content in use says about one CVE, whatever machines there
// are.
type Flaw struct {
	ID       string
	Title    string
	Severity model.Severity
	// Package is the product for a heading, the one with the most statements.
	Package    string
	References []model.Reference
	// Detections are the ids under which findings of the flaw are kept: its own,
	// and that of a detection that has it among its aliases, which is Through.
	Detections []string
	Through    string
	// Studied is the detection that was written for it, "" when only version data
	// names it. Reviewed is who has read that detection.
	Studied  string
	Reviewed []string
	// Automatic is the detection that a program has made for it and that no person has read,
	// "" without one. It answers for no machine here. What it finds is a finding.
	Automatic string
	// Probe is true when a web address can be checked for it.
	Probe bool
	// Statements are those of the version data and of the detection, by release.
	Statements []FlawStatement
	// Covered are the releases with version data that was read in full, Partly
	// those with data that was not.
	Covered []Release
	Partly  []Release
	// TakenBack is true when the content has withdrawn what it said.
	TakenBack bool
	// Programs are what it is about beside packages: programs and libraries that no
	// package manager installs, and systems of devices. No list of packages has them, so
	// only the facts of a machine can tell.
	Programs []string
}

// Release names a release of a distribution.
type Release struct {
	Distro  string `json:"distro"`
	Release string `json:"release"`
}

// Platform is written as Fix.Platform.
func (r Release) Platform() string { return strings.TrimSpace(r.Distro + " " + r.Release) }

// covers reports whether a machine on a platform runs the release. "rhel 9" is
// the release of a machine on "rhel 9.4".
func (r Release) covers(platform string) bool {
	distro, version, _ := strings.Cut(platform, " ")
	return distro == r.Distro && model.ReleaseMatches(r.Release, version)
}

// FlawStatement is what one source says about the flaw in one package of one
// release.
type FlawStatement struct {
	Release
	Package string `json:"package"`
	Module  string `json:"module,omitempty"`
	// Status is fixed, unfixed or not_affected. Undetermined is true when the
	// feed names the package and has no answer yet.
	Status       model.RowStatus `json:"status"`
	Undetermined bool            `json:"undetermined,omitempty"`
	Fixed        string          `json:"fixed,omitempty"`
	Introduced   string          `json:"introduced,omitempty"`
	// Subscription names the service that publishes the fix, "" when everybody
	// gets it.
	Subscription string          `json:"subscription,omitempty"`
	Ecosystem    model.Ecosystem `json:"ecosystem"`
	Source       model.RowSource `json:"source"`
	// Need is how many machines on the release have an open finding, Machines how
	// many run it.
	Need     int `json:"need"`
	Machines int `json:"machines"`
}

// StatementOf is a row of a detection or of the version data as a statement.
func StatementOf(r model.Row) FlawStatement {
	s := FlawStatement{Release: Release{Distro: r.Distro, Release: r.Release}, Package: r.Package, Module: r.Module, Status: r.Status, Fixed: r.Fixed, Introduced: r.Introduced, Ecosystem: r.Ecosystem, Source: r.Source}
	if s.Status == "" {
		s.Status = model.StatusUnfixed
		if s.Fixed != "" {
			s.Status = model.StatusFixed
		}
	}
	return s
}

// UsualPackage is the one that most statements are about, the first in the
// alphabet of several.
func UsualPackage(list []FlawStatement) string {
	n := map[string]int{}
	for _, s := range list {
		n[s.Package]++
	}
	best := ""
	for name, k := range n {
		if best == "" || k > n[best] || k == n[best] && name < best {
			best = name
		}
	}
	return best
}

// CVEMachineRow is a machine as the store knows it, for an answer about one
// flaw.
type CVEMachineRow struct {
	Machine MachineRef
	Kind    AccessKind
	OS      string
	// Platform is the release as the version data names it.
	Platform string
	Owner    string
	Trouble  Trouble
	// Paused is true for a machine that nobody scans now. What was found on it is open
	// until somebody looks again.
	Paused bool
	// LastGoodScanAt is zero for a machine that was never read. ContentVersion is
	// the content of that scan, Failed how many detections failed in it.
	LastGoodScanAt time.Time
	ContentVersion int64
	Failed         int
	Versions       VersionState
	// Finding is the most urgent one of the flaw, nil without any.
	Finding *Finding
	// Installed are the packages that were built from one of the sources that the
	// question names.
	Installed []InstalledPackage
	// Unread is true when the last good scan could not read what is installed.
	// Installed is empty then and means nothing.
	Unread bool
	// NotCompared are packages of the machine that the last scan could not hold
	// against the version data, by name.
	NotCompared []model.NotChecked
	// NotComparedN is their number. It is larger than the list when there are more
	// than MaxNotChecked.
	NotComparedN int
}

// CVEState divides the machines that have a flaw. The other answers are those
// of model.WhyAnswer.
type CVEState string

const (
	CVEExposed    CVEState = "exposed"     // a setting was looked at, or none matters
	CVEByVersion  CVEState = "by_version"  // the version has the flaw, and nobody looked at settings
	CVEUndecided  CVEState = "undecided"   // the version has it, and a setting could not be read
	CVENotExposed CVEState = "not_exposed" // a setting keeps it from being reached
	CVEAccepted   CVEState = "accepted"
	CVEFalseAlarm CVEState = "false_alarm"
)

// CVEStates returns them, the most urgent first.
func CVEStates() []CVEState {
	return []CVEState{CVEExposed, CVEByVersion, CVEUndecided, CVENotExposed, CVEAccepted, CVEFalseAlarm}
}

// CVEMachine is the answer about one flaw on one machine.
type CVEMachine struct {
	Machine  MachineRef `json:"machine"`
	Owner    string     `json:"owner,omitempty"`
	OS       string     `json:"os,omitempty"`
	Kind     AccessKind `json:"kind"`
	Platform string     `json:"platform,omitempty"`
	// Mark is "has", "has_not", "not_known" or "see_there". Answer is one of the
	// ten of the page "why not", and State divides AnswerHasIt.
	Mark   model.WhyMark   `json:"mark"`
	Answer model.WhyAnswer `json:"answer"`
	State  CVEState        `json:"state,omitempty"`
	// Trouble is why the machine was not read, for AnswerNotRead. Paused is true for a
	// machine that nobody scans now, whatever its answer is.
	Trouble Trouble `json:"trouble,omitempty"`
	Paused  bool    `json:"paused,omitempty"`
	// Reason says it in one sentence. It holds names from the machine and is
	// plain text.
	Reason string `json:"reason"`
	// Package is the installed package that decided, with its version and the one
	// it was compared with.
	Package   string `json:"package,omitempty"`
	Installed string `json:"installed,omitempty"`
	Fixed     string `json:"fixed,omitempty"`
	// CheckedAt is the last good scan, zero for a machine that was never read.
	CheckedAt time.Time `json:"checked_at,omitzero"`
	// The fields below are those of an open finding. Applies is the answer to "does it
	// apply here?", and Vulnerability the key of the thing to fix that it belongs to.
	FindingID     string    `json:"finding_id,omitempty"`
	Applies       Answer    `json:"applies,omitempty"`
	Vulnerability string    `json:"vulnerability,omitempty"`
	DueAt         time.Time `json:"due_at,omitzero"`
	Late          bool      `json:"late,omitempty"`
	Work          WorkState `json:"work,omitempty"`
	Task          *TaskRef  `json:"task,omitempty"`

	urgency int
	// unsure is set for a machine that the list of its packages calls clear, and of
	// which only its facts can tell. It is the reason why, for the case that nobody
	// has them: see settle.
	unsure string
}

// CVEGroup is a part of the machines with the same answer.
type CVEGroup struct {
	Mark   model.WhyMark   `json:"mark"`
	Answer model.WhyAnswer `json:"answer"`
	State  CVEState        `json:"state,omitempty"`
	Title  string          `json:"title"`
	About  string          `json:"about"`
	N      int             `json:"machines"`
	// Late counts those past their date.
	Late int `json:"late,omitempty"`
	// Parts divide the group: by reason for "not known", by system for "does not
	// have it". First are the first machines, at most MaxCVEFirst.
	Parts []CVEPart    `json:"parts"`
	First []CVEMachine `json:"first"`
	// Query are the parameters of the list of machines for this group.
	Query string `json:"query"`
}

// CVEPart is a line in a group.
type CVEPart struct {
	Label string `json:"label"`
	N     int    `json:"machines"`
}

// MaxCVEFirst is how many machines a group shows.
const MaxCVEFirst = 6

// CVEPage is the page of one flaw.
type CVEPage struct {
	ID       string         `json:"id"`
	Title    string         `json:"title"`
	Severity model.Severity `json:"severity"`
	Package  string         `json:"package,omitempty"`
	// Known is false when neither the content nor a list of attacks names the
	// CVE. Every machine is then "not known", and never clear.
	Known bool `json:"known"`
	// Detection is the detection that was written for it, Through the one that
	// answers for it under another number. Without both, version data decides.
	// Automatic is one that a program has made and that no person has read.
	Detection  string            `json:"detection,omitempty"`
	Automatic  string            `json:"automatic,omitempty"`
	Through    string            `json:"through,omitempty"`
	ReviewedBy []string          `json:"reviewed_by"`
	References []model.Reference `json:"references"`
	// Attacks is the whole record.
	Attacks AttackRecord `json:"attacks"`

	// The numbers count machines, each once, also those that are paused. Have is
	// divided by States, and Have, Unknown and Clear add up to Machines.
	Machines int              `json:"machines"`
	Have     int              `json:"have"`
	Unknown  int              `json:"unknown"`
	Clear    int              `json:"clear"`
	States   map[CVEState]int `json:"states"`
	// NotRead are those of Unknown that nobody has read for today: never, not for
	// more than FreshDays, paused, or because the last scan did not get in. Paused are
	// those of Machines that nobody scans now, HavePaused those of them that have it.
	NotRead    int        `json:"not_read"`
	Paused     int        `json:"paused"`
	HavePaused int        `json:"have_paused"`
	Late       int        `json:"late"`
	Groups     []CVEGroup `json:"groups"`

	// Fixed is what each release says, those with machines that need it first.
	Fixed []FlawStatement `json:"fixed"`
	// FirstSeen is the first day on which the flaw was found here, and where.
	FirstSeenAt time.Time   `json:"first_seen_at,omitzero"`
	FirstSeenOn *MachineRef `json:"first_seen_on,omitempty"`
	// Reports are links of the organisation, Provaset reports that this console
	// has made with the flaw in them, the newest first, and MadeTotal how many
	// there are.
	Reports   LinkedReports  `json:"reports"`
	Made      []CVEReport    `json:"made"`
	MadeTotal int            `json:"made_total"`
	Changes   []AttackChange `json:"changes"`
	// ContentVersion is the content behind the answers.
	ContentVersion int64 `json:"content_version"`
}

// CVEReport is a report of this console.
type CVEReport struct {
	ID    string     `json:"id"`
	Title string     `json:"title"`
	Type  ReportType `json:"type"`
	At    time.Time  `json:"at"`
}

// CVEMachineFilter selects from the list of machines of a flaw. A zero field
// selects everything.
type CVEMachineFilter struct {
	Marks   []model.WhyMark
	Answers []model.WhyAnswer
	States  []CVEState
	Owner   string
	// Query is a part of the name of a machine.
	Query string
	// Read is false for machines that no scan has ever read, true for the others,
	// nil for both. Paused does the same for machines that nobody scans now.
	Read, Paused *bool
}

func (f CVEMachineFilter) keep(m CVEMachine) bool {
	return (len(f.Marks) == 0 || slices.Contains(f.Marks, m.Mark)) && (len(f.Answers) == 0 || slices.Contains(f.Answers, m.Answer)) && (len(f.States) == 0 || slices.Contains(f.States, m.State)) &&
		(f.Read == nil || *f.Read != m.CheckedAt.IsZero()) && (f.Paused == nil || *f.Paused == m.Paused) && (f.Owner == "" || strings.EqualFold(f.Owner, m.Owner)) && (f.Query == "" || strings.Contains(strings.ToLower(m.Machine.Name), strings.ToLower(f.Query)))
}

// statementsFor returns what is said about the release of a machine, the most
// specific release first: rows of "rhel 9.4" win over those of "rhel 9" for the
// same package.
func (f *Flaw) statementsFor(platform string) []FlawStatement {
	var out []FlawStatement
	if platform == "" {
		return out
	}
	for _, s := range f.Statements {
		if s.Distro != "" && s.covers(platform) {
			out = append(out, s)
		}
	}
	slices.SortStableFunc(out, func(a, b FlawStatement) int { return len(b.Release.Release) - len(a.Release.Release) })
	seen := map[string]int{}
	return slices.DeleteFunc(out, func(s FlawStatement) bool {
		key := s.Package + "\x00" + s.Module
		if size, ok := seen[key]; ok {
			return len(s.Release.Release) < size
		}
		seen[key] = len(s.Release.Release)
		return false
	})
}

// packagesFor are the packages that the flaw is about on a platform: those of
// its release, or else those of other releases of the distribution.
func (f *Flaw) packagesFor(platform string) (here, distro []string) {
	name, _, _ := strings.Cut(platform, " ")
	for _, s := range f.statementsFor(platform) {
		here = append(here, s.Package)
	}
	for _, s := range f.Statements {
		if s.Distro == name && name != "" {
			distro = append(distro, s.Package)
		}
	}
	slices.Sort(here)
	slices.Sort(distro)
	return slices.Compact(here), slices.Compact(distro)
}

// Sources are all packages that a statement names, for a look at what is
// installed.
func (f *Flaw) Sources() []string {
	var out []string
	for _, s := range f.Statements {
		out = append(out, s.Package)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// AnswerFor says whether a machine has the flaw, in one of the ten answers of the
// page "why not". It rests on what the store has: the finding, the last scan, the
// packages, and the version data of today. The page "why not" goes through the
// facts of the last scan and has every step. Where the two could differ, this one
// says "not known": it never calls a machine clear that no scan has compared.
//
// now decides whether an exception is in force and a date is over.
func (f *Flaw) AnswerFor(m CVEMachineRow, active int64, compare model.CompareFunc, now time.Time) CVEMachine {
	x := CVEMachine{Machine: m.Machine, Owner: m.Owner, OS: m.OS, Kind: m.Kind, Platform: m.Platform, CheckedAt: m.LastGoodScanAt}
	if x.Platform == "" && m.Finding != nil {
		// The last scan was made before the console kept the release of a machine.
		x.Platform = m.Finding.Fix.Platform()
	}
	if f.answer(&x, m, active, compare, now); m.Paused {
		x.pause(m)
	}
	x.Mark = x.Answer.Mark()
	return x
}

// pause says that nobody scans the machine now. What was found there is still open.
// Everything else is of the day of its last scan, and no answer for today.
func (x *CVEMachine) pause(m CVEMachineRow) {
	read := ", and no scan has ever read it"
	if !m.LastGoodScanAt.IsZero() {
		read = ", and was read last on " + m.LastGoodScanAt.UTC().Format("2 January 2006")
	}
	if x.Paused = true; x.Answer == model.AnswerHasIt {
		x.Reason += ". The machine is paused" + read
		return
	}
	x.Answer, x.Reason, x.Trouble, x.unsure = model.AnswerNotRead, "The machine is paused"+read, TroubleNone, ""
	if x.FindingID == "" {
		x.Package, x.Installed, x.Fixed = "", "", ""
	}
}

// Unsure is the reason why only the facts of the machine can tell whether the answer
// "does not have it" is right, "" for an answer that stands.
func (x *CVEMachine) Unsure() string { return x.unsure }

// settle replaces an unsure answer by the one that the code of a scan gives from the
// facts of the machine. sure is nil when there are no facts any more, or nobody who
// can read them: then nobody knows until the next scan.
func (x *CVEMachine) settle(sure *model.Explanation) {
	why := x.unsure
	if x.unsure = ""; why == "" {
		return
	}
	switch {
	case sure == nil:
		x.Answer, x.Reason, x.Fixed = model.AnswerNotRun, why, ""
	case sure.Answer == x.Answer:
	case sure.Answer == model.AnswerHasIt:
		// No scan has said so, and what is counted as open is on the list of findings.
		x.Answer, x.Package, x.Installed, x.Fixed = model.AnswerNotRun, Visible(sure.Package, 200), Visible(sure.Installed, 200), Visible(sure.Fixed, 200)
		x.Reason = "By data that is newer than the last scan it has the flaw. The next scan decides"
	default:
		x.Answer, x.Package, x.Installed, x.Fixed = sure.Answer, Visible(sure.Package, 200), Visible(sure.Installed, 200), Visible(sure.Fixed, 200)
		x.Reason = answerInShort(sure)
	}
	x.Mark = x.Answer.Mark()
}

// answerInShort is the reason of an answer in the words of this page.
func answerInShort(x *model.Explanation) string {
	switch x.Answer {
	case model.AnswerRepaired:
		return "The installed version has the fix"
	case model.AnswerNotInstalled:
		return "The package is not on the machine"
	case model.AnswerNotAffected:
		switch {
		case x.Op == "<":
			return "The installed version is older than the flaw"
		case x.Reason != "" && x.Package != "":
			return Visible(WithoutPaths(x.Reason), 300)
		}
		return "The vendor says that this system does not have it"
	case model.AnswerNoStatement:
		if x.Reason != "" && len(x.Packages) > 0 && x.Package == "" {
			return Visible(WithoutPaths(x.Reason), 300)
		}
		return "The content says nothing about this CVE for " + Visible(cmp.Or(x.System, "this system"), 60)
	case model.AnswerNoData:
		return "Nothing in the content names this CVE"
	case model.AnswerOtherEntry:
		return "The entry " + Visible(x.Through, 60) + " stands for it here"
	case model.AnswerNotRead:
		return "A part of the machine that decides could not be read"
	}
	return Visible(cmp.Or(WithoutPaths(x.Reason), x.Title), 300)
}

func (f *Flaw) answer(x *CVEMachine, m CVEMachineRow, active int64, compare model.CompareFunc, now time.Time) {
	say := func(a model.WhyAnswer, reason string) { x.Answer, x.Reason = a, reason }
	if n := m.Finding; n != nil && n.State == FindingOpen {
		x.FindingID, x.Package, x.Installed, x.Fixed, x.urgency = n.ID, Visible(n.Package, 200), Visible(n.InstalledVersion, 200), n.FixedVersion, Urgency(n.Shown(), n.Priority, n.KEV, n.Reviewed)
		x.Applies, x.Vulnerability = n.Answer(), VulnKey(n.Fix)
		if x.Late, x.Work = n.Overdue(now), n.Work.State; !n.Accepted(now) { // an accepted one has no date
			x.DueAt = n.DueAt
		}
		if n.Verdict == model.VerdictVersionUnknown {
			switch {
			case n.Fix.Kind == FixStop:
				say(model.AnswerNotCompared, "The package is gone, and a program of it still runs. Which version runs is not known")
				return
			case n.Fix.Kind == FixUnread:
				say(model.AnswerNotRead, "What is installed could not be read")
				return
			case len(n.MissingFacts) > 0:
				say(model.AnswerNotRead, "A part of the machine that decides could not be read")
				return
			case n.Basis == model.BasisNoRow && n.Fix.Kind != FixBuild:
				say(model.AnswerNoStatement, "The content says nothing about this CVE for "+Visible(cmp.Or(m.Platform, m.OS, "this system"), 60))
				return
			}
			say(model.AnswerNotCompared, "The installed version cannot be held against the data")
			switch {
			case n.Fix.Kind == FixRestart:
				x.Reason = "The fix is on the disk, and what runs is older"
			case n.Fix.Kind == FixNewer:
				x.Reason = "The vendor names a fix of an older version only"
			case n.Fix.Kind == FixLivePatch:
				x.Reason = "A live patch with the fix is installed, and it is not known whether it is loaded"
			case n.Fix.Kind == FixDisputed:
				x.Reason = "The detection and the feed name different fixed versions"
			case n.Fix.Kind == FixBuild:
				x.Reason = "The installed build is another one than the vendor data is for"
			case n.Basis == model.BasisUndetermined:
				x.Reason = "The vendor has not said yet whether " + x.Package + " is affected"
			}
			return
		}
		x.Answer = model.AnswerHasIt
		switch {
		case n.Accepted(now) && n.ExceptionKind == ExceptionFalseAlarm:
			x.State, x.Reason = CVEFalseAlarm, "Somebody has called it a false alarm"
		case n.Accepted(now):
			x.State, x.Reason = CVEAccepted, "The risk is accepted until "+n.AcceptedUntil.UTC().Format("2 January 2006")
		case n.Verdict == model.VerdictAffectedNotExposed:
			x.State, x.Reason = CVENotExposed, "The flaw is there, and a setting keeps it from being reached"
		case n.Shown() == model.VerdictExposed:
			x.State, x.Reason = CVEExposed, "The version has the flaw, and nothing prevents the attack"
		case n.Shown() == ExposedByVersion:
			x.State, x.Reason = CVEByVersion, "The version has the flaw. Nobody has looked at a setting"
		case n.Verdict == model.VerdictPotential:
			x.State, x.Reason = CVEUndecided, "The version that the machine shows has it. Nobody has looked at the package itself"
		default:
			x.State, x.Reason = CVEUndecided, "The version has the flaw, and a setting that decides could not be read"
		}
		switch {
		case m.Trouble == TroubleNone, m.Paused: // pause says when it was read
		case m.Trouble == TroubleOutdated:
			x.Reason += ". The last scan was more than " + strconv.Itoa(FreshDays) + " days ago"
		default:
			x.Reason += ". The last scan did not get in"
		}
		return
	}
	switch {
	case m.LastGoodScanAt.IsZero():
		x.Trouble = m.Trouble
		say(model.AnswerNotRead, "The machine was never read")
		return
	case m.Trouble == TroubleOutdated:
		x.Trouble = m.Trouble
		say(model.AnswerNotRead, "The last scan was more than "+strconv.Itoa(FreshDays)+" days ago, on "+m.LastGoodScanAt.UTC().Format("2 January 2006"))
		return
	case m.Trouble != TroubleNone:
		x.Trouble = m.Trouble
		say(model.AnswerNotRead, "The last scan did not get in. The last good one is of "+m.LastGoodScanAt.UTC().Format("2 January 2006"))
		return
	}
	if m.Kind == AccessWeb {
		reason := "A look at a web address cannot see this package"
		if f.Probe {
			reason = "The web address does not show whether it has the flaw"
		}
		if n := m.Finding; n != nil && n.State == FindingResolved {
			reason = "Since " + n.ClosedAt.UTC().Format("2 January 2006") + " the server shows another version. That proves no fix"
		}
		say(model.AnswerNotRun, reason)
		return
	}
	// What an earlier scan has closed is no answer for today: the list of packages,
	// what can be compared and the data can all be others since. It gives the day.
	f.fromPackages(x, m, active, compare)
	if n := m.Finding; n != nil && n.State == FindingResolved && x.Answer.Mark() == model.MarkHasNot {
		day := n.ClosedAt.UTC().Format("2 January 2006")
		switch {
		case x.Answer == model.AnswerNotInstalled && n.Resolution == ResolvedPackageGone:
			x.Package, x.Reason = Visible(n.Package, 200), "The package is gone since "+day
		case x.Answer == model.AnswerRepaired && n.Resolution == ResolvedFixedVersion:
			x.Reason = "Repaired on " + day
		}
	}
}

// fromPackages answers from the list of the installed packages.
func (f *Flaw) fromPackages(x *CVEMachine, m CVEMachineRow, active int64, compare model.CompareFunc) {
	say := func(a model.WhyAnswer, reason string) { x.Answer, x.Reason = a, reason }
	if m.Unread || m.Versions == VersionUnread {
		say(model.AnswerNotRead, "The list of the installed packages or the release could not be read")
		return
	}
	if len(f.Programs) > 0 {
		// The list of the packages can say "has it not", and the program lies beside them.
		defer func() {
			if x.Answer.Mark() != model.MarkHas {
				x.unsure = "It is about " + Visible(strings.Join(f.Programs[:min(len(f.Programs), 3)], ", "), 200) + " too, and there are no facts of a scan that has looked for it"
			}
		}()
	}
	if len(f.Statements) == 0 {
		reason := "Nothing in the content names this CVE"
		if f.TakenBack {
			reason = "The content has taken back what it said about this CVE"
		} else if f.Automatic != "" {
			reason = "Only a check that nobody has reviewed names this CVE"
		}
		say(model.AnswerNoData, reason)
		return
	}
	if m.Platform == "" {
		say(model.AnswerNoStatement, "The system of this machine is not known")
		return
	}
	here, distro := f.packagesFor(m.Platform)
	kernel, program := false, false
	for _, s := range f.Statements {
		kernel = kernel || slices.Contains(distro, s.Package) && kernels.IsSource(s.Ecosystem, s.Package)
		program = program || s.Distro == "" // a program wherever it comes from. No list of packages has it
	}
	for _, c := range m.NotCompared {
		if slices.Contains(distro, c.Package) || slices.ContainsFunc(m.Installed, func(p InstalledPackage) bool { return p.Name == c.Package }) || kernel && c.Package == model.RunningKernel {
			x.Package = Visible(c.Package, 200)
			say(model.AnswerNotCompared, Visible(c.Reason, 300))
			return
		}
	}
	var there, elsewhere []InstalledPackage
	for _, p := range m.Installed {
		switch source := cmp.Or(p.Source, p.Name); {
		case slices.Contains(here, source) || slices.Contains(here, p.Name):
			there = append(there, p)
		case slices.Contains(distro, source) || slices.Contains(distro, p.Name):
			elsewhere = append(elsewhere, p)
		}
	}
	newer := m.ContentVersion != active
	switch {
	case m.Failed > 0 && f.Studied != "" && (len(there) > 0 || program):
		// Only this detection looks at the settings, and at programs that no package
		// brought. One has failed on the machine. Which one is in the log.
		say(model.AnswerNotRun, "A detection failed on this machine in the last scan")
	case m.NotComparedN > len(m.NotCompared) && (len(there) > 0 || kernel):
		// The list was cut, so nobody can say that this package is not on it.
		if len(there) > 0 {
			x.Package, x.Installed = Visible(there[0].Name, 200), Visible(there[0].Version, 200)
		}
		say(model.AnswerNotCompared, "The last scan could not compare "+strconv.Itoa(m.NotComparedN)+" packages, and this one can be among them")
	case len(elsewhere) > 0:
		// Another release of the distribution names it, and this one says nothing.
		x.Package, x.Installed = Visible(elsewhere[0].Name, 200), Visible(elsewhere[0].Version, 200)
		say(model.AnswerNoStatement, "The content says nothing about this CVE in "+Visible(elsewhere[0].Name, 100)+" for "+Visible(m.Platform, 60))
	case len(here) == 0 && !program:
		// Somebody has to speak for this release. What other releases of the distribution
		// call the package does not say what it is called here: python3.11 is not there,
		// and python3.12 may have the flaw.
		say(model.AnswerNoStatement, "The content says nothing about this CVE for "+Visible(m.Platform, 60))
	case len(there) == 0:
		x.Package = Visible(strings.Join(here[:min(len(here), 3)], ", "), 200)
		say(model.AnswerNotInstalled, "The package is not on the machine")
		// A kernel can run without a package, and a scan with older data had no reason
		// to look for the program.
		if newer && (kernel || program) {
			x.unsure = newerData
		}
	default:
		f.compared(x, m, there, active, compare)
		// The scan knows whose build a package is, of which release and of which stream,
		// and which kernel runs. The list of the packages has none of it, so without the
		// word of a scan with the same data nobody is called clear.
		switch {
		case x.Answer.Mark() != model.MarkHasNot:
		case newer:
			x.unsure = newerData
		case slices.ContainsFunc(f.statementsFor(m.Platform), func(s FlawStatement) bool { return s.Module != "" }), slices.ContainsFunc(there, func(p InstalledPackage) bool { return strings.Contains(p.Version, ".module") }):
			x.unsure = "The package comes in several streams, and it is not known which one is installed"
		}
	}
}

// newerData is why the last scan of a machine is no answer.
const newerData = "The data is newer than the last scan of this machine. The next scan decides"

// compared holds the installed packages against the statements for the release.
// The last scan has done the same and found nothing. When the content is the one
// of that scan, its word counts: it knows which kernel runs and where a build comes
// from. When the content is newer, a version below the fix is a flaw that the next
// scan will find, and any other answer is unsure.
func (f *Flaw) compared(x *CVEMachine, m CVEMachineRow, there []InstalledPackage, active int64, compare model.CompareFunc) {
	say := func(a model.WhyAnswer, reason string) { x.Answer, x.Reason = a, reason }
	// A release can have two ranges, such as that of its own packages and one of a
	// version that it never had. Whoever has the fix of one is repaired, also when his
	// version is older than the flaw in the other.
	open, older, repaired, named := false, false, false, false
	for _, s := range f.statementsFor(m.Platform) {
		for _, p := range there {
			if cmp.Or(p.Source, p.Name) != s.Package && p.Name != s.Package {
				continue
			}
			// Two versions that cannot be compared leave the answer open.
			is := func(version string, want func(int) bool) bool {
				if compare == nil {
					return false
				}
				c, err := compare(s.Ecosystem.Scheme(), p.Version, version)
				return err == nil && want(c)
			}
			switch {
			case s.Undetermined:
				open = true
			case s.Status == model.StatusNotAffected:
				if !named {
					named, x.Package, x.Installed = true, Visible(p.Name, 200), Visible(p.Version, 200)
				}
			case s.Introduced != "" && is(s.Introduced, func(c int) bool { return c < 0 }):
				older = true
				if !named {
					named, x.Package, x.Installed = true, Visible(p.Name, 200), Visible(p.Version, 200)
				}
			case s.Status == model.StatusFixed && is(s.Fixed, func(c int) bool { return c >= 0 }):
				if !repaired {
					named, repaired, x.Package, x.Installed, x.Fixed = true, true, Visible(p.Name, 200), Visible(p.Version, 200), s.Fixed
				}
			default:
				open = true
			}
		}
	}
	switch {
	case open && m.ContentVersion != active:
		x.Package, x.Installed, x.Fixed = Visible(there[0].Name, 200), Visible(there[0].Version, 200), ""
		say(model.AnswerNotRun, newerData)
	case open:
		say(model.AnswerNotAffected, "The last scan has compared it and found that this machine does not have it")
	case repaired:
		say(model.AnswerRepaired, "The installed version has the fix")
	case older:
		say(model.AnswerNotAffected, "The installed version is older than the flaw")
	default:
		say(model.AnswerNotAffected, "The vendor says that this system does not have it")
	}
}

// cveOrder is the order of the parts on the page: who has it, who nobody knows
// about, and the others.
var cveOrder = []model.WhyMark{model.MarkHas, model.MarkUnknown, model.MarkSee, model.MarkHasNot}

// SortCVEMachines puts them in the order of the page.
func SortCVEMachines(list []CVEMachine) {
	answers := model.WhyAnswers()
	slices.SortStableFunc(list, func(a, b CVEMachine) int {
		return cmp.Or(slices.Index(cveOrder, a.Mark)-slices.Index(cveOrder, b.Mark), slices.Index(CVEStates(), a.State)-slices.Index(CVEStates(), b.State), slices.Index(answers, a.Answer)-slices.Index(answers, b.Answer),
			b.urgency-a.urgency, compareDue(a.DueAt, b.DueAt), strings.Compare(strings.ToLower(a.Machine.Name), strings.ToLower(b.Machine.Name)), strings.Compare(a.Machine.ID, b.Machine.ID))
	})
}

// compareDue puts the earliest date first and what has none last.
func compareDue(a, b time.Time) int {
	switch {
	case a.IsZero() && b.IsZero():
		return 0
	case a.IsZero():
		return 1
	case b.IsZero():
		return -1
	}
	return a.Compare(b)
}

// GroupCVEMachines makes the groups of the page from a sorted list. "Not read"
// has three: paused, never read, and not read today.
func GroupCVEMachines(list []CVEMachine) []CVEGroup {
	groups := []CVEGroup{}
	place := map[string]int{}
	parts := map[string]map[string]int{}
	for _, m := range list {
		paused := m.Answer == model.AnswerNotRead && m.Paused
		never := m.Answer == model.AnswerNotRead && m.CheckedAt.IsZero() && !paused
		key := string(m.Answer) + "/" + string(m.State)
		switch {
		case paused:
			key += "/paused"
		case never:
			key += "/never"
		}
		i, ok := place[key]
		if !ok {
			i = len(groups)
			place[key], parts[key] = i, map[string]int{}
			title, about := cveGroupWords(m, never)
			q := "answer=" + string(m.Answer)
			if m.State != "" {
				q += "&state=" + string(m.State)
			}
			switch {
			case paused:
				q += "&paused=true"
			case m.Answer == model.AnswerNotRead:
				q += "&paused=false&read=" + strconv.FormatBool(!never)
			}
			groups = append(groups, CVEGroup{Mark: m.Mark, Answer: m.Answer, State: m.State, Title: title, About: about, First: []CVEMachine{}, Parts: []CVEPart{}, Query: q})
		}
		g := &groups[i]
		g.N++
		if m.Late {
			g.Late++
		}
		if len(g.First) < MaxCVEFirst {
			g.First = append(g.First, m)
		}
		label := cmp.Or(m.Platform, m.OS)
		if m.Mark == model.MarkUnknown {
			label = m.Reason
			if paused {
				label = "The machine is paused"
			} else if m.Trouble != TroubleNone {
				label = TroubleWords(m.Trouble)
			}
		}
		if m.Mark != model.MarkHas && label != "" {
			parts[key][label]++
		}
	}
	for key, i := range place {
		for label, n := range parts[key] {
			groups[i].Parts = append(groups[i].Parts, CVEPart{Label: Visible(label, 300), N: n})
		}
		slices.SortFunc(groups[i].Parts, func(a, b CVEPart) int { return cmp.Or(b.N-a.N, strings.Compare(a.Label, b.Label)) })
	}
	return groups
}

// TroubleWords says why a machine was not read, finer than TroubleLabel: on this
// page it is the reason why nobody knows.
func TroubleWords(t Trouble) string {
	switch t {
	case TroubleKeyWaits:
		return "The host key waits for approval"
	case TroubleNotSetUp:
		return "The machine is not set up yet"
	case TroubleNeverScanned:
		return "No scan has looked at it yet"
	case TroubleLogin:
		return "The machine did not accept the key"
	case TroubleOutdated:
		return "The last scan was more than " + strconv.Itoa(FreshDays) + " days ago"
	case TroubleRepaired:
		return "The login works again, and no scan has looked at it since"
	}
	return TroubleLabel(t)
}

func cveGroupWords(m CVEMachine, never bool) (title, about string) {
	switch m.State {
	case CVEExposed:
		return "Have it, exposed", "The version has the flaw, the part is in use, and nothing prevents the attack"
	case CVEByVersion:
		return "Have it, by version", "The version has the flaw. Nobody has looked at a setting"
	case CVEUndecided:
		return "Have it, exposure not known", "The version has the flaw, and a setting that decides could not be read"
	case CVENotExposed:
		return "Have it, not exposed", "The flaw is there, and a setting keeps it from being reached"
	case CVEAccepted:
		return "Have it, risk accepted", "Somebody has accepted the risk for a time"
	case CVEFalseAlarm:
		return "Have it, called a false alarm", "Somebody says that the result is wrong"
	}
	switch m.Answer {
	case model.AnswerNotRead:
		if m.Paused {
			return "Not known: paused", "Nobody scans these machines now, and what was read before does not count for today"
		}
		if never {
			return "Not known: never read", "No scan has read these machines yet"
		}
		return "Not known: not read by the last scan", "The login, the network, the host key, or the list of the packages. An answer from before does not count, and none that is more than " + strconv.Itoa(FreshDays) + " days old"
	case model.AnswerNoStatement:
		return "Not known: no statement for this system", "The vendor says nothing about this CVE for the release, or the content has no data for it"
	case model.AnswerNoData:
		return "Not known: no data about this CVE", "Nothing in the content names it. That says nothing about the machines"
	case model.AnswerNotCompared:
		return "Not known: could not be compared", "The installed version cannot be held against the data"
	case model.AnswerNotRun:
		return "Not known: not checked for it", "A web address, a detection that failed, or data that is newer than the last scan"
	case model.AnswerRepaired:
		return "Repaired", "The fixed version or a later one was read by the last scan"
	case model.AnswerNotAffected:
		return "Not affected", "The vendor says so, or the code on this release is older than the flaw"
	case model.AnswerNotInstalled:
		return "Not installed", "The package is not on the machine"
	case model.AnswerOtherEntry:
		return "Another entry answers for it", "They are one flaw under two numbers"
	}
	return m.Answer.Title(), ""
}
