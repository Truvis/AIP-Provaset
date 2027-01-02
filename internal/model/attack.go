package model

import (
	"cmp"
	"slices"
	"strings"
)

// What is known about attacks on one CVE (docs/research/intel.md section 2,
// CONSOLE_NEXT.md N11). The record is joined from files of the signed content.
// Every statement in it names who says so, and nothing in it is computed from
// anything but such statements.

// Attack is one of the four answers to "do attackers use it?". There is no
// fifth: nothing says "not used".
type Attack string

const (
	// AttackUsed: at least one accepted source states attempts or success.
	AttackUsed Attack = "exploited"
	// AttackCodePublic: no such statement, and code or a proof of concept is
	// published.
	AttackCodePublic Attack = "exploit_public"
	// AttackNoReport: the sources were read, and none of them names the flaw.
	// That is no statement that nobody uses it. AttackRecord.Assessment says
	// whether somebody has looked at it at all.
	AttackNoReport Attack = "none_stated"
	// AttackNotKnown: nothing was read, or what was read is too old.
	AttackNotKnown Attack = "not_looked"
)

// Attacks returns the answers, the one with the most weight first. "Not known"
// stands before "no report found": nobody has looked there.
func Attacks() []Attack {
	return []Attack{AttackUsed, AttackCodePublic, AttackNotKnown, AttackNoReport}
}

// Weight orders the answers, the highest number first. An unknown word counts
// as "not known".
func (a Attack) Weight() int {
	if i := slices.Index(Attacks(), a); i >= 0 {
		return len(Attacks()) - i
	}
	return AttackNotKnown.Weight()
}

// AttackFeed is a source of the record. The list is closed: a file of another
// feed is not read.
type AttackFeed string

const (
	FeedKEV     AttackFeed = "cisa-kev"     // the catalogue of known exploited flaws, every field
	FeedSSVC    AttackFeed = "cisa-ssvc"    // CISA's assessment of a flaw: exploitation, automatable, impact
	FeedRecords AttackFeed = "cve-records"  // the day of a CVE record and its references with the tag "exploit"
	FeedATTACK  AttackFeed = "mitre-attack" // techniques, and the logs that show them
	FeedMapping AttackFeed = "ctid-kev"     // which techniques go with a flaw of the catalogue, made by people
	FeedNotes   AttackFeed = "provaset"     // our own claims, each with its source
	FeedTTI     AttackFeed = "tti"          // links to reports of TRUV.IS (docs/INTEL.md)
)

// PackedAttackFeeds are the feeds of bundles of the kind attacks.
func PackedAttackFeeds() []AttackFeed {
	return []AttackFeed{FeedKEV, FeedSSVC, FeedRecords, FeedATTACK, FeedMapping}
}

// Why an answer is AttackNotKnown.
const (
	AttackNoData   = "no_data"   // the content has no data about attacks
	AttackOneList  = "one_list"  // it has CISA's list of attacked flaws, and not what CISA has assessed
	AttackOldData  = "old"       // the data is older than MaxAttackAge
	AttackNotNamed = "not_named" // the content knows nothing about this flaw, so nobody asked the sources for it
	AttackUnread   = "not_read"  // a line of a list could not be read, and it can be about this flaw
	AttackTooNew   = "too_new"   // the flaw became public after the lists were read
	// AttackNoContent: the console has no content in use, or checks it at this moment.
	AttackNoContent = "no_content"
)

// MaxAttackAge is how many days after a source was read its silence still says
// something. A statement stays true for ever.
const MaxAttackAge = 14

// AttackRecord is everything that is known about attacks on one CVE. Days are
// YYYY-MM-DD, or YYYY-MM when a source names no day.
type AttackRecord struct {
	ID     string `json:"id"`
	Answer Attack `json:"answer"`
	// Missing is set for AttackNotKnown: AttackNoData, AttackOneList, AttackOldData,
	// AttackNotNamed, AttackUnread or AttackTooNew.
	Missing string `json:"missing,omitempty"`
	// Published is the day of the CVE record. ObservedSince is the first use
	// that a source has seen, ReportedSince the first day on which one wrote
	// about it, and ListedSince the first day on a list of a public body. They
	// are three days and never stand for each other.
	Published     string `json:"published,omitempty"`
	ObservedSince string `json:"observed_since,omitempty"`
	ReportedSince string `json:"reported_since,omitempty"`
	ListedSince   string `json:"listed_since,omitempty"`
	// Ransomware is RansomwareKnown when a source says so. RansomwareNotKnown
	// means that the sources that would say it do not: it is no "no".
	Ransomware string `json:"ransomware,omitempty"`
	// TracesFirst is true when CISA asks to save the evidence before anything
	// is changed on the machine.
	TracesFirst bool `json:"traces_first"`
	// Asked is what CISA asks for, in its words.
	Asked string `json:"asked,omitempty"`
	// Statements say that attackers use it, those that saw it themselves
	// first. Repeated are the ones that only pass on another one: they are
	// shown folded and never counted. Looked saw nothing.
	Statements []AttackStatement `json:"statements"`
	Repeated   []AttackStatement `json:"repeated"`
	Looked     []AttackStatement `json:"looked"`
	// Code says that exploit code is public. There is never a link to it.
	Code []ExploitCode `json:"code"`
	// Assessment is that of CISA, nil when CISA has not looked at the flaw.
	Assessment *AttackAssessment `json:"assessment,omitempty"`
	Techniques []AttackTechnique `json:"techniques"`
	Hints      []AttackHint      `json:"hints"`
	// Named are attackers and malware that a source names with this flaw. A
	// person has read each of these sources.
	Named []AttackName `json:"named"`
	// Read are the sources behind the answer with the day on which each was
	// read, also those that say nothing.
	Read []AttackSource `json:"read"`
}

// The values of AttackRecord.Ransomware.
const (
	RansomwareKnown    = "known"
	RansomwareNotKnown = "not_known_to_source"
)

// Hand says how a publisher knows what it states.
type Hand string

const (
	HandFirst     Hand = "first"     // it saw the attacks itself
	HandReport    Hand = "report"    // it reports with proof that others saw them
	HandAuthority Hand = "authority" // a public body lists the flaw and shows no evidence
	HandRepeated  Hand = "repeated"  // it passes on what another one says
)

// The signals of a statement. The last three are the words of GCVE-BCP-07,
// which says itself that they are not interchangeable.
const (
	SignalAttemptsOrSuccess = "attempts_or_success" // the meaning of the CISA catalogue
	SignalAttempts          = "in_the_wild_attempts"
	SignalExploited         = "successful_exploitation"
	SignalCompromise        = "confirmed_compromise"
)

// AttackSignals returns every signal.
func AttackSignals() []string {
	return []string{SignalAttemptsOrSuccess, SignalAttempts, SignalExploited, SignalCompromise}
}

// AttackStatement is what one source says, with the days and the words.
type AttackStatement struct {
	Feed      AttackFeed `json:"feed"`
	Publisher string     `json:"publisher"`
	Hand      Hand       `json:"hand,omitempty"`
	Signal    string     `json:"signal,omitempty"`
	// URL is where a person can read it. Title and Report name a report.
	URL    string `json:"url"`
	Title  string `json:"title,omitempty"`
	Report string `json:"report,omitempty"`
	// Published is the day of the report, Listed that of a list, Observed the
	// first use that the source has seen, LastReported the latest activity that
	// it knows and AsOf the day for which it speaks.
	Published    string `json:"published,omitempty"`
	Listed       string `json:"listed,omitempty"`
	Observed     string `json:"observed,omitempty"`
	LastReported string `json:"last_reported,omitempty"`
	AsOf         string `json:"as_of,omitempty"`
	// Due is the date that CISA sets for agencies of the United States, and for
	// nobody else.
	Due        string `json:"cisa_due,omitempty"`
	Ransomware string `json:"ransomware,omitempty"`
	// Words are the exact words of the source. Empty when Provaset may link to
	// it and not quote it.
	Words string `json:"words,omitempty"`
	// Proofs are addresses that a report gives as its proof.
	Proofs []string `json:"proofs,omitempty"`
	AttackReview
}

// Who made an entry.
const (
	MadeByFeed   = "feed"   // read from a list by code
	MadeByRule   = "rule"   // found in a report by the rule of docs/INTEL.md
	MadeByAgent  = "agent"  // taken from a page by a program that reads, its words proved by code
	MadeByPerson = "person" // written by a person
)

// AttackReview says who made an entry and who has read its source.
type AttackReview struct {
	By string `json:"by"`
	// ReadOn is the day on which the source was read.
	ReadOn string `json:"read_on,omitempty"`
	// ReviewedBy is the person who has read the source, "" when nobody has. A
	// page then says so. Statements first hand and names of attackers are never
	// without one.
	ReviewedBy string `json:"reviewed_by,omitempty"`
	ReviewedOn string `json:"reviewed_on,omitempty"`
}

// The levels of ExploitCode.Level.
const (
	CodeConcept = "proof_of_concept" // CISA's assessment says that a proof of concept is public
	CodePublic  = "public_code"      // the CVE record has a reference with the tag "exploit"
)

// ExploitCode says that code is public, who says so, where and since when.
type ExploitCode struct {
	Level string     `json:"level"`
	Feed  AttackFeed `json:"feed"`
	// Publisher is who says it: CISA, or the issuer of the CVE record.
	Publisher string `json:"publisher"`
	// Where is the name of a site, for example "www.exploit-db.com". It is text
	// and no link.
	Where string `json:"where,omitempty"`
	// Since is the day of the statement and not that of the code.
	Since string `json:"since,omitempty"`
}

// The answers of an AttackAssessment to "is it used?".
const (
	SSVCNone   = "none"
	SSVCPoC    = "poc"
	SSVCActive = "active"
)

// AttackAssessment are the three values of CISA for a flaw. They are a first
// look, mostly on the day after the CVE was published, and are seldom changed
// later. They are never shown without their day.
type AttackAssessment struct {
	Exploitation string `json:"exploitation"`
	Automatable  bool   `json:"automatable"`
	Impact       string `json:"impact"` // partial or total
	On           string `json:"on"`
	URL          string `json:"url"`
}

// The roles of a technique.
const (
	RoleWayIn       = "way_in"
	RoleFirstEffect = "first_effect"
	RoleLaterEffect = "later_effect"
)

// AttackRoles returns every role in the order of an attack.
func AttackRoles() []string { return []string{RoleWayIn, RoleFirstEffect, RoleLaterEffect} }

// AttackTechnique is a technique of ATT&CK that goes with the flaw.
type AttackTechnique struct {
	ID   string `json:"id"`
	Name string `json:"name,omitempty"`
	Role string `json:"role"`
	URL  string `json:"url"`
	// Platforms are those that ATT&CK lists: "Linux", "Windows",
	// "Containers", "Network Devices" and others. Empty when the content has no
	// ATT&CK data.
	Platforms []string `json:"platforms"`
	// Feed is FeedMapping, or FeedNotes for a proposal of Provaset, which is
	// not reviewed as long as ReviewedBy is empty. Why is the reason of a
	// proposal, Was an id that ATT&CK has replaced by this one.
	Feed AttackFeed `json:"feed"`
	Why  string     `json:"why,omitempty"`
	Was  string     `json:"was,omitempty"`
	// Logs are the places where ATT&CK says that the technique shows.
	Logs []AttackLogs `json:"logs"`
	AttackReview
}

// Fits reports whether a technique can be used on a platform. A technique
// without platforms fits everywhere: nobody has said where it does not.
func (t AttackTechnique) Fits(platform string) bool {
	return platform == "" || len(t.Platforms) == 0 || slices.Contains(t.Platforms, platform)
}

// AttackLogs is an analytic of ATT&CK for some platforms.
type AttackLogs struct {
	ID        string   `json:"id"` // AN0220
	URL       string   `json:"url"`
	Platforms []string `json:"platforms"`
	// Text is what to look for, in the words of ATT&CK.
	Text    string            `json:"text,omitempty"`
	Sources []AttackLogSource `json:"sources"`
}

// AttackLogSource is one log.
type AttackLogSource struct {
	Name    string `json:"name"`    // auditd:SYSCALL
	Channel string `json:"channel"` // execve
	Shows   string `json:"shows"`   // Process Creation
}

// AttackHint is one thing to look for on a machine, in our words, with the
// source that it comes from.
type AttackHint struct {
	Text      string   `json:"text"`
	LookIn    []string `json:"look_in"`
	Publisher string   `json:"publisher"`
	URL       string   `json:"url"`
	Words     string   `json:"words,omitempty"`
	AttackReview
}

// The kinds and the verbs of an AttackName.
var (
	attackNameKinds = []string{"actor", "malware", "ransomware", "campaign"}
	attackNameVerbs = []string{"exploited", "attributed", "similar", "suspected", "researched"}
)

// AttackNameKinds returns what a name can be of.
func AttackNameKinds() []string { return slices.Clone(attackNameKinds) }

// AttackNameVerbs returns what a source can say about a name and a flaw. The
// verb of the source stays: "researched" is not "exploited".
func AttackNameVerbs() []string { return slices.Clone(attackNameVerbs) }

// AttackName is an attacker or malware that a source names with this flaw.
type AttackName struct {
	Kind      string `json:"kind"`
	Name      string `json:"name"` // as the source writes it
	Says      string `json:"says"`
	Publisher string `json:"publisher"`
	URL       string `json:"url"`
	Published string `json:"published"`
	Words     string `json:"words,omitempty"`
	AttackID  string `json:"attack_id,omitempty"` // of ATT&CK, G0138
	AttackReview
}

// AttackSource is one source with its age.
type AttackSource struct {
	Feed      AttackFeed `json:"feed"`
	Publisher string     `json:"publisher"`
	URL       string     `json:"url"`
	Licence   string     `json:"licence"`
	// Notice is what the licence asks to show.
	Notice string `json:"notice,omitempty"`
	// Version is that of the data, for example "20.2" of ATT&CK.
	Version string `json:"version,omitempty"`
	// AsOf is the day of the data and ReadOn the day on which it was read. Old
	// is true when that is more than MaxAttackAge days ago.
	AsOf   string `json:"as_of"`
	ReadOn string `json:"read_on"`
	Old    bool   `json:"old"`
	// Entries is how many flaws, reports or techniques it has.
	Entries int `json:"entries"`
	// Names is true when the source has an entry about the flaw of the record.
	Names bool `json:"names"`
	// Status is that of the file in the content, Problem why it is not the
	// newest one.
	Status  BundleStatus `json:"status"`
	Problem string       `json:"problem,omitempty"`
}

// AttackDay is one point in the time line of a flaw.
type AttackDay struct {
	Day  string `json:"day"`
	Kind string `json:"kind"`
	// Publisher is who says it, "" for the day of the CVE record. Of has a
	// detail for some kinds: a report, or the name of a site.
	Publisher string `json:"publisher,omitempty"`
	Of        string `json:"of,omitempty"`
	// Attack is true for a day that is about attacks and not about code or
	// papers.
	Attack bool `json:"attack"`
}

// The kinds of AttackDay.
const (
	DayPublished  = "published"
	DayObserved   = "observed"
	DayReported   = "reported"
	DayListed     = "listed"
	DayCode       = "code"
	DayAssessed   = "assessed"
	DayLooked     = "looked"
	DayLastReport = "last_reported"
)

// Timeline puts the days of the record in order.
func (r *AttackRecord) Timeline() []AttackDay {
	out := []AttackDay{}
	add := func(day, kind, publisher, of string, attack bool) {
		if d := (AttackDay{Day: day, Kind: kind, Publisher: publisher, Of: of, Attack: attack}); day != "" && !slices.Contains(out, d) {
			out = append(out, d)
		}
	}
	add(r.Published, DayPublished, "", "", false)
	for _, s := range r.Statements {
		add(s.Observed, DayObserved, s.Publisher, "", true)
		add(s.Published, DayReported, s.Publisher, s.Report, true)
		add(s.Listed, DayListed, s.Publisher, "", true)
		add(s.LastReported, DayLastReport, s.Publisher, s.Report, true)
	}
	for _, c := range r.Code {
		add(c.Since, DayCode, c.Publisher, cmp.Or(c.Where, c.Level), false)
	}
	if a := r.Assessment; a != nil && a.Exploitation == SSVCNone {
		add(a.On, DayAssessed, "CISA", "", false)
	}
	for _, s := range r.Looked {
		add(s.Published, DayLooked, s.Publisher, "", false)
	}
	// A month stands before its days.
	slices.SortStableFunc(out, func(a, b AttackDay) int { return strings.Compare(a.Day, b.Day) })
	return out
}

// Normalize replaces nil lists with empty ones.
func (r *AttackRecord) Normalize() {
	r.Statements, r.Repeated, r.Looked = notNil(r.Statements), notNil(r.Repeated), notNil(r.Looked)
	r.Code, r.Hints, r.Named, r.Read, r.Techniques = notNil(r.Code), notNil(r.Hints), notNil(r.Named), notNil(r.Read), notNil(r.Techniques)
	for i := range r.Techniques {
		t := &r.Techniques[i]
		t.Platforms, t.Logs = notNil(t.Platforms), notNil(t.Logs)
	}
}

func notNil[T any](list []T) []T {
	if list == nil {
		return []T{}
	}
	return list
}
