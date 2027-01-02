package core

import (
	"context"
	"time"

	"provaset/internal/model"
)

// What is known about attacks on a flaw, and the page of one flaw
// (CONSOLE_NEXT.md N11 and N13, docs/research/intel.md 2 to 4). The record comes
// from the signed content, and content/engine joins it. The store keeps the short
// form for each flaw that has a finding, so that lists can filter and group by it.

// Attack is one of the four answers to "do attackers use it?". There is no
// fifth: nothing says "not used".
type Attack = model.Attack

// AttackState is the short form of a record.
type AttackState struct {
	Answer Attack `json:"answer"`
	// Listed is true when CISA lists the flaw, Reported when a threat report
	// proves its use. The two stand side by side, and neither is turned into the
	// other. Without both, a statement that a person has read says it.
	Listed   bool `json:"cisa"`
	Reported bool `json:"threat_report"`
	// Assessed is true when CISA has looked at the flaw. A flaw without a report
	// that nobody has looked at is another thing than one that somebody has.
	Assessed    bool `json:"assessed"`
	Ransomware  bool `json:"ransomware"`
	TracesFirst bool `json:"traces_first"`
	// Since is the first day of its use that a source names, or the first day on
	// a list: YYYY-MM-DD, or YYYY-MM.
	Since string `json:"since,omitempty"`
}

// Used reports whether at least one source says that attackers use the flaw.
func (a AttackState) Used() bool { return a.Answer == AttackUsed }

// worse is the state of a detection that answers for two flaws.
func (a AttackState) worse(b AttackState) AttackState {
	if b.Answer.Weight() > a.Answer.Weight() {
		a, b = b, a
	}
	a.Listed, a.Reported, a.Ransomware, a.TracesFirst, a.Assessed = a.Listed || b.Listed, a.Reported || b.Reported, a.Ransomware || b.Ransomware, a.TracesFirst || b.TracesFirst, a.Assessed || b.Assessed
	if a.Used() && b.Used() && b.Since != "" && (a.Since == "" || b.Since < a.Since) {
		a.Since = b.Since
	}
	return a
}

// WorstAttack is the state of a detection that answers for several flaws.
func WorstAttack(list []AttackState) AttackState {
	out := AttackState{Answer: AttackNotKnown}
	for i, a := range list {
		if i == 0 {
			out = a
		} else {
			out = out.worse(a)
		}
	}
	return out
}

// AttackKnown is a flaw of the store with the state that it has there.
type AttackKnown struct {
	DetectionID string
	// Open is the number of its open findings, those under an exception
	// included.
	Open  int
	Also  []string // further CVEs that the detection answers for
	State AttackState
	// Stored is false for a flaw that has no state yet.
	Stored bool
}

// AttackChangeKind says what is different.
type AttackChangeKind string

const (
	// AttackAnswerChanged: another one of the four answers.
	AttackAnswerChanged AttackChangeKind = "answer"
	// AttackRansomware: ransomware use became known, or is no longer known.
	AttackRansomware AttackChangeKind = "ransomware"
	// AttackListed: CISA put the flaw on its list or took it off, while the
	// answer stayed.
	AttackListed AttackChangeKind = "cisa"
)

// AttackChange is a change of what is known about one flaw here. It is written
// when new content comes into use, and never changed.
type AttackChange struct {
	At          time.Time        `json:"at"`
	DetectionID string           `json:"detection_id"`
	Title       string           `json:"title"`
	Kind        AttackChangeKind `json:"kind"`
	Before      AttackState      `json:"before"`
	After       AttackState      `json:"after"`
	// ContentVersion is the content that brought it.
	ContentVersion int64 `json:"content_version"`
	// Machines had an open finding of the flaw at that moment, Exposed an exposed
	// one, by version included.
	Machines int `json:"machines"`
	Exposed  int `json:"exposed"`
}

// Better reports whether the change says less about attacks than before.
func (c AttackChange) Better() bool {
	switch c.Kind {
	case AttackRansomware:
		return !c.After.Ransomware
	case AttackListed:
		return !c.After.Listed
	}
	return c.After.Answer.Weight() < c.Before.Answer.Weight()
}

// AttackChanges compares two states of a flaw. An answer that was "not known"
// before because nothing had been read is no news, unless attackers use the flaw.
func AttackChanges(before, after AttackState) []AttackChangeKind {
	var out []AttackChangeKind
	switch {
	case before.Answer != after.Answer && (before.Answer != AttackNotKnown || after.Used()) && (after.Answer != AttackNotKnown || before.Used()):
		out = append(out, AttackAnswerChanged)
	case before.Listed != after.Listed && after.Used():
		out = append(out, AttackListed)
	}
	if before.Ransomware != after.Ransomware && (after.Ransomware || after.Used()) {
		out = append(out, AttackRansomware)
	}
	return out
}

// AttackSettings is what an admin decides about the data.
type AttackSettings struct {
	// ThreatReports shows links to the reports of TRUV.IS and counts them as a
	// statement that a flaw is used (docs/INTEL.md section 3).
	ThreatReports bool `json:"threat_reports"`
}

// AttackCounts divide the open findings by the answers.
type AttackCounts struct {
	Answer Attack `json:"answer"`
	// Findings and Flaws are open and under no exception. Assessed counts flaws
	// that CISA has looked at.
	Findings int `json:"findings"`
	Flaws    int `json:"flaws"`
	Assessed int `json:"assessed"`
	// Ransomware counts flaws that ransomware is known to use.
	Ransomware int `json:"ransomware"`
}

// AttackOverview is the page about the data.
type AttackOverview struct {
	// Sources are the lists of the content in use with their age. Missing is why
	// no answer but "used" can be given now: AttackNoData or AttackOldData of
	// package model, "" when all is well.
	Sources []model.AttackSource `json:"sources"`
	Missing string               `json:"missing,omitempty"`
	// Counts has all four answers, in the order of model.Attacks.
	Counts   []AttackCounts `json:"counts"`
	Settings AttackSettings `json:"settings"`
	// Changes are the last ones.
	Changes []AttackChange `json:"changes"`
	// LeftOut names lists that are not used, and why.
	LeftOut []LeftOutSource `json:"left_out"`
}

// LeftOutSource is a list that Provaset does not use.
type LeftOutSource struct {
	Name string `json:"name"`
	Why  string `json:"why"`
}

// LeftOutSources are the lists of docs/research/intel.md that need a permission
// which nobody has asked for or got yet, or that may not be used at all.
func LeftOutSources() []LeftOutSource {
	return []LeftOutSource{
		{"List of the EU (EUVD, CSIRTs network)", "No licence stands at the data. A question to ENISA is open"},
		{"EPSS", "Whether the daily forecast may be passed on is a question to FIRST"},
		{"VulnCheck KEV", "Two texts of its terms do not fit together"},
		{"Shadowserver", "Its licence forbids to pass the data on"},
		{"Exploit-DB, Metasploit", "Not in the register of sources, or refused there"},
		{"GreyNoise", "Its terms allow internal use only"},
	}
}

// Attacks answers questions about attacks and about one flaw. Reading needs
// viewer, the settings need admin. internal/console/core implements it.
//
//console:service
type Attacks interface {
	// Record returns everything that is known about attacks on a CVE. It is
	// never "not found": for a flaw that nobody knows, the answer is "not known".
	Record(ctx context.Context, p Principal, cve string) (AttackRecord, error)
	// CVE is the page of one flaw: how many machines have it, for how many
	// nobody knows, and what fixes it.
	CVE(ctx context.Context, p Principal, cve string) (CVEPage, error)
	// Machines lists every enabled machine with its answer about one flaw.
	Machines(ctx context.Context, p Principal, cve string, f CVEMachineFilter, page Page) (List[CVEMachine], error)
	// Overview is the page about the lists.
	Overview(ctx context.Context, p Principal) (AttackOverview, error)
	// Changes lists what became known, the last change first. "" means every
	// flaw.
	Changes(ctx context.Context, p Principal, cve string, page Page) (List[AttackChange], error)
	Settings(ctx context.Context, p Principal) (AttackSettings, error)
	SaveSettings(ctx context.Context, p Principal, in AttackSettings) (AttackSettings, error)
}

// AttackRecord is the record of the content with the sentence that a page
// begins with.
type AttackRecord struct {
	model.AttackRecord
	// Sentence says it in one or two sentences, Need what an attacker needs
	// first, "" when nobody knows.
	Sentence string            `json:"sentence"`
	Need     string            `json:"need,omitempty"`
	Timeline []model.AttackDay `json:"timeline"`
}

// AttackContent is what the service needs from the content in use.
// internal/console/engine implements it.
type AttackContent interface {
	// AttackRecord is never nil.
	AttackRecord(cve string) *model.AttackRecord
	// AttackSources lists the lists, and why there is no answer, "" when there
	// is one.
	AttackSources() (sources []model.AttackSource, missing string)
	// Flaw is what the content says about a CVE itself. ok is false when
	// nothing in it names the CVE.
	Flaw(cve string) (f Flaw, ok bool)
	// SettingsChanged makes the marks of the store again.
	SettingsChanged(ctx context.Context) error
}

// AttacksMissingText puts the reason why the lists about attacks give no answer into words,
// for the end of a sentence. It is "" when there is an answer.
func AttacksMissingText(missing string) string {
	switch missing {
	case "":
		return ""
	case model.AttackOldData:
		return "the lists about attacks are too old"
	case model.AttackOneList:
		return "only CISA's list of attacked flaws was read"
	case model.AttackUnread:
		return "a line of a list about attacks could not be read"
	case model.AttackNotNamed: // the lists are there
		return "the content does not name this flaw, so nobody has looked for attacks"
	case model.AttackNoContent:
		return "the detection content is not loaded yet"
	case model.AttackTooNew:
		return "the flaw is newer than the lists about attacks"
	}
	return "the content has no lists about attacks"
}

// AttackExplainer is a second thing that an AttackContent can be. It answers from the
// facts of the last good scans, with the code of a scan, for machines of which the list
// of the packages does not tell enough. A machine without facts is not in the answer.
type AttackExplainer interface {
	Explained(ctx context.Context, r Reader, cve string, machineIDs []string) (map[string]model.Explanation, error)
}

// AttackReader reads what the store keeps.
type AttackReader interface {
	// AttackStates returns every flaw that has or had a finding.
	AttackStates(ctx context.Context) ([]AttackKnown, error)
	// AttackNumbers counts the open findings by answer.
	AttackNumbers(ctx context.Context) ([]AttackCounts, error)
	// AttackChanges lists the changes of a detection, or of all with "".
	AttackChanges(ctx context.Context, detectionID string, page Page) (List[AttackChange], error)
	// OpenOfDetections returns the open findings of some detections with what a
	// change that is written back needs.
	OpenOfDetections(ctx context.Context, detectionIDs []string) ([]Finding, error)
	// CVEMachines returns every machine with what an answer about a flaw
	// needs, the findings of the detections and the packages that were built from
	// one of the sources.
	CVEMachines(ctx context.Context, detectionIDs, sources []string) ([]CVEMachineRow, error)
	// ReportsNaming returns the newest finished reports that name one of some
	// flaws, and how many there are.
	ReportsNaming(ctx context.Context, flaws []string, most int) ([]Report, int, error)
}

// AttackWriter changes it.
type AttackWriter interface {
	// SaveAttackStates stores the states of detections that the store has. The
	// others are left out.
	SaveAttackStates(ctx context.Context, states map[string]AttackState) error
	// AddAttackStates does the same for those that have no state yet.
	AddAttackStates(ctx context.Context, states map[string]AttackState) error
	AddAttackChanges(ctx context.Context, changes []AttackChange) error
}

// SettingAttacks is the key of AttackSettings.
const SettingAttacks = "attacks"

// ActionAttackSettings is a change of AttackSettings.
const ActionAttackSettings Action = "setting.attacks"

// UsedChanged is the change of an open finding when new content says that
// attackers use its flaw, or no longer says so. The verdict stays: what others do
// elsewhere changes nothing on this machine. The date follows the policy. ok is
// false when nothing is different.
func UsedChanged(f Finding, used bool, m Machine, policy *TargetPolicy, version int64, at time.Time) (FindingChange, bool) {
	if f.State != FindingOpen || f.KEV == used {
		return FindingChange{}, false
	}
	before := f.Snapshot(at)
	n := f
	n.KEV = used
	policy.SetDue(&n, m, at)
	return FindingChange{Finding: n, Events: []FindingEvent{{FindingID: f.ID, At: at, Kind: EventChanged, Cause: CauseContent, ContentVersion: version, Before: &before, After: n.Snapshot(at), Reason: ReasonAttacks}}}, true
}

// ReasonAttacks is the Reason of an EventChanged that says nothing but whether
// attackers use the flaw. AttackChange has it for the flaw as a whole.
const ReasonAttacks = "attacks"
