package model

import "slices"

// ToFixKind says what a person has to do.
type ToFixKind string

const (
	ToFixUpdate       ToFixKind = "update"       // install an update that everybody gets
	ToFixRestart      ToFixKind = "restart"      // the update is installed, and the machine has to start again
	ToFixSetting      ToFixKind = "setting"      // no update ends it, and a setting does
	ToFixSubscription ToFixKind = "subscription" // the update is for subscribers of a service
	ToFixBranch       ToFixKind = "newer_branch" // the installed branch gets no repair, a newer one has it
	ToFixRelease      ToFixKind = "release"      // the release, the model or the program gets no repairs any more
	ToFixNone         ToFixKind = "none"         // the maker has no update yet
	ToFixOther        ToFixKind = "other"        // something without a package. The title says what
)

// ToFixKinds returns every kind, what a person can do at once first.
func ToFixKinds() []ToFixKind {
	return []ToFixKind{ToFixUpdate, ToFixRestart, ToFixSetting, ToFixSubscription, ToFixBranch, ToFixRelease, ToFixOther, ToFixNone}
}

// ToFix is one thing to fix on one machine (SPEC section 5.5): an update, however many
// flaws it ends, a package that has none yet, or a setting.
type ToFix struct {
	Kind ToFixKind `json:"kind"`
	// Possible is true when the findings are only possible: nobody has approved the identity
	// of what gave the version, or no process is known to use the library.
	Possible bool `json:"possible,omitempty"`
	// Package is what is updated: the source package, the program or the system. Installed is
	// the name of the installed package that stands for it.
	Package   string `json:"package,omitempty"`
	Module    string `json:"module,omitempty"`
	Installed string `json:"installed,omitempty"`
	Place     string `json:"place,omitempty"` // of something that no package brought
	// Kernel is true for a kernel. Its flaws are looked up in its parts, and an update counts
	// after the machine has started again.
	Kernel bool `json:"kernel,omitempty"`
	// Version is the installed one, and FixedVersion the lowest that ends every flaw of the
	// entry. Several that cannot be compared stand in FixedVersions.
	Version       string   `json:"version,omitempty"`
	FixedVersion  string   `json:"fixed_version,omitempty"`
	FixedVersions []string `json:"fixed_versions,omitempty"`
	Subscription  string   `json:"subscription,omitempty"`
	// InstalledIsHigher is that of AffectedPackage: the number of the installed build is above
	// the one with the fix, and it does not have it.
	InstalledIsHigher bool `json:"installed_is_higher,omitempty"`
	// Title is that of the finding, for an entry about a single one.
	Title string `json:"title,omitempty"`
	// Severity is the highest of the flaws that count: those that apply, those of which that is
	// not known, and those that something more can open. Without any of them it is that of the
	// rest, and Counts is false. Highest is that of all flaws of the entry.
	Severity Level `json:"severity"`
	Highest  Level `json:"highest"`
	// Counts is true when at least one flaw counts. Entries without one stand behind all others.
	Counts bool `json:"counts"`
	// Flaws is how many the entry ends, Answer the most urgent answer among them, and Applies
	// how many of them have which answer.
	Flaws   int          `json:"flaws"`
	Answer  Answer       `json:"answer"`
	Applies AnswerCounts `json:"applies"`
	// Why is the reason of an entry with one flaw.
	Why string `json:"why,omitempty"`
	// ShutBy are steps that shut flaws out before an update is there, the one for the most
	// flaws first.
	ShutBy []ShutBy `json:"shut_by,omitempty"`
	// Attacked is how many of the flaws are used in attacks, and AttackedApplies their answers.
	Attacked        int          `json:"attacked"`
	AttackedApplies AnswerCounts `json:"attacked_applies"`
	AttackedIDs     []string     `json:"attacked_ids,omitempty"` // at most MaxNamedFlaws
	// First are the most urgent flaws, at most MaxFirstFlaws, in the order of their answers and
	// the attacked ones before the others.
	First []string `json:"first"`
	// Programs are those that use it now, and Reach is from where the widest of them can be
	// reached.
	Programs []string `json:"programs,omitempty"`
	Reach    Reach    `json:"reach,omitempty"`
	// Restart says what has to start again after the update: the machine, or the programs.
	Restart ToFixStart `json:"restart,omitempty"`
}

// ToFixStart is what has to start again before an update counts.
type ToFixStart string

const (
	StartMachine  ToFixStart = "machine"
	StartPrograms ToFixStart = "programs"
)

// Limits of an entry.
const (
	MaxNamedFlaws = 20
	MaxFirstFlaws = 5
)

// StateOf returns the state, UseNotKnown for nil.
func (u *Use) StateOf() UseState {
	if u == nil || !slices.Contains(UseStates(), u.State) {
		return UseNotKnown
	}
	return u.State
}
