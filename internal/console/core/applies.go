package core

import (
	"cmp"
	"regexp"
	"slices"
	"strings"

	"provaset/internal/model"
)

// Does a flaw apply on a machine? The version of a package says that the flaw is there.
// Whether somebody can get at it is decided by more: a setting, a program that runs, a
// part that is built in, a person who opens something. Each of these is a condition, and
// the conditions of a flaw on one machine give one of five answers.
//
// This file is the one place that makes the answer. Everything that knows a condition
// fills in an AppliesCondition and nothing else: the detections do it in ConditionsOf, and
// what a scan saw in use is one more condition, useCondition. The conditions of the content
// (branch applies) come as further ones of the same list. The types have the names and the
// values that internal/model has on the branch applies, so that they can become aliases of
// these.
//
// No answer closes a flaw, hides it, lowers its rating or changes its verdict. Only a scan
// that reads the repaired version ends it.

// Answer says whether a flaw applies on a machine.
type Answer string

const (
	// AnswerYes: every condition is there.
	AnswerYes Answer = "yes"
	// AnswerNotChecked: a condition could not be read, or only the version is known. It
	// counts like AnswerYes.
	AnswerNotChecked Answer = "not_checked"
	// AnswerOnlyIf: somebody has to do something, or what stands in the way was read and
	// nobody has proven that it protects.
	AnswerOnlyIf Answer = "only_if"
	// AnswerProtected: a setting of the machine stands in the way, and that is proven.
	AnswerProtected Answer = "protected"
	// AnswerNotInUse: nothing uses the part with the flaw, and that is proven.
	AnswerNotInUse Answer = "not_in_use"
)

// Answers returns every answer, the most urgent first. The store keeps the place in this
// list, from 1.
func Answers() []Answer {
	return []Answer{AnswerYes, AnswerNotChecked, AnswerOnlyIf, AnswerProtected, AnswerNotInUse}
}

// Place is the number of the answer in Answers, from 1. What nobody knows is "not checked".
func (a Answer) Place() int {
	if i := slices.Index(Answers(), a); i >= 0 {
		return i + 1
	}
	return AnswerNotChecked.Place()
}

// AnswerAt is the answer with a number.
func AnswerAt(place int) Answer {
	if all := Answers(); place >= 1 && place <= len(all) {
		return all[place-1]
	}
	return AnswerNotChecked
}

// Counts reports whether a flaw with this answer decides about the severity of the thing
// to fix. Where no flaw counts, all of them do: nothing is rated lower because of an answer.
func (a Answer) Counts() bool { return a.Place() <= AnswerOnlyIf.Place() }

// Word is the answer for people.
func (a Answer) Word() string {
	return [...]string{"Yes", "Not checked", "Only if", "Protected", "Not in use"}[a.Place()-1]
}

// ConditionState says what the machine told about a condition.
type ConditionState string

const (
	ConditionThere    ConditionState = "there"
	ConditionNotThere ConditionState = "not_there"
	// ConditionNotRead: the machine did not tell, or nobody knows what to ask.
	ConditionNotRead ConditionState = "not_read"
	// ConditionPerson: somebody has to do something, which no reading can show.
	ConditionPerson ConditionState = "person"
)

// AppliesCondition is one thing that a flaw takes, and what the last scan read about it on one
// machine.
type AppliesCondition struct {
	State ConditionState `json:"state"`
	// Needs is the condition as a statement: "A login has a time limit".
	Needs string `json:"needs"`
	// Read is what was read: "LoginGraceTime 120". For ConditionNotRead it says what could
	// not be read. Code is set when it stands there as on the machine.
	Read string `json:"read,omitempty"`
	Code bool   `json:"-"`
	// Word is the answer when the condition is not there and that is proven:
	// AnswerProtected for a setting, AnswerNotInUse for a part that nothing uses.
	Word   Answer `json:"word,omitempty"`
	Proven bool   `json:"proven,omitempty"`
	// Keep is the setting that has to stay until the update is in, when it stands in the way.
	Keep string `json:"keep,omitempty"`
	// Command lets the scanner read what it could not.
	Command string `json:"command,omitempty"`
	// Short is the reason in a few words, for a list. Without it Read stands there.
	Short string `json:"-"`
	// Use marks the condition that useCondition makes. That something runs is never enough
	// for "Yes".
	Use bool `json:"-"`
}

// Applies is the answer for one flaw on one machine.
type Applies struct {
	Answer Answer `json:"answer"`
	// Why is one short reason: "LoginGraceTime 0". Behind "Only if" it reads on after the word:
	// "somebody changes LoginGraceTime 0". It is "" when the word says it all.
	Why        string             `json:"why,omitempty"`
	Conditions []AppliesCondition `json:"conditions,omitempty"`
}

// Judge makes the answer out of the conditions. The first line that fits counts:
//
//	a condition is not there, and that is proven      Protected, or Not in use
//	a condition is not there, and nobody has shown it Only if
//	a condition could not be read, or only the version is known
//	                                                  Not checked
//	somebody has to do something                      Only if
//	every condition is there                          Yes
//
// The version is the first condition and never enough on its own. versionIsAll says that
// a person has looked and that the flaw takes nothing else.
func Judge(conditions []AppliesCondition, versionIsAll bool) Applies {
	out := Applies{Conditions: conditions}
	decide := func(a Answer, c AppliesCondition) Applies {
		if out.Answer, out.Why = a, cmp.Or(c.Short, c.Read, c.Needs); a == AnswerOnlyIf {
			out.Why = c.change()
		}
		return out
	}
	for _, c := range conditions {
		if c.State == ConditionNotThere && c.Proven && (c.Word == AnswerProtected || c.Word == AnswerNotInUse) {
			return decide(c.Word, c)
		}
	}
	for _, want := range []struct {
		state  ConditionState
		answer Answer
	}{{ConditionNotThere, AnswerOnlyIf}, {ConditionNotRead, AnswerNotChecked}} {
		if i := slices.IndexFunc(conditions, func(c AppliesCondition) bool { return c.State == want.state }); i >= 0 {
			return decide(want.answer, conditions[i])
		}
	}
	if more := slices.ContainsFunc(conditions[min(1, len(conditions)):], func(c AppliesCondition) bool { return !c.Use || c.State != ConditionThere }); !more && !versionIsAll {
		out.Answer = AnswerNotChecked
		return out
	}
	if i := slices.IndexFunc(conditions, func(c AppliesCondition) bool { return c.State == ConditionPerson }); i >= 0 {
		return decide(AnswerOnlyIf, conditions[i])
	}
	out.Answer = AnswerYes
	for _, c := range slices.Backward(conditions[min(1, len(conditions)):]) {
		if out.Why = cmp.Or(c.Short, c.Read); !c.Use { // what the detection looked at says more
			break
		}
	}
	return out
}

// change is what has to happen before the flaw applies, as it reads on after "Only if". What was
// read would say the opposite: "Only if LoginGraceTime 0".
func (c AppliesCondition) change() string {
	setting := cmp.Or(c.Keep, c.Read)
	if c.State == ConditionNotThere && c.Word == AnswerProtected && setting != "" {
		return "somebody changes " + setting
	}
	s := cmp.Or(c.Short, c.Needs, c.Read)
	if len(s) > 1 && s[1] >= 'a' && s[1] <= 'z' || strings.HasPrefix(s, "A ") { // not "SSH is on"
		s = strings.ToLower(s[:1]) + s[1:]
	}
	return s
}

// answerOfUse is what the use of a thing says about a flaw in it, "" when it says nothing.
// This is the whole table from what a scan saw to an answer:
//
//	not in this build, not installed  Not in use: proven for this machine
//	on the disk, can be started       Only if: it did not run, and somebody can start it
//	not known, blocked                Not checked, as without it. What a block is worth is
//	                                  not proven before the branch applies
//	in use                            nothing. That it runs is no "Yes"
func answerOfUse(use model.UseState) Answer {
	switch use {
	case model.UseNotBuilt, model.UseNotInstalled:
		return AnswerNotInUse
	case model.UseOnDisk, model.UseCanStart:
		return AnswerOnlyIf
	}
	return ""
}

// useAsked reports whether the use of the thing is a question for a finding. It is none while
// nobody knows whether the version has the flaw.
func useAsked(shown model.Verdict) bool {
	return shown != model.VerdictVersionUnknown && shown != model.VerdictPotential
}

// useOpen reports whether the use can make a flaw with this basis "Only if": a detection that
// has looked at its own condition and found it there has the answer already.
func useOpen(shown model.Verdict, basis model.Basis) bool {
	return shown != model.VerdictExposed || basis == model.BasisUnconditional
}

// useCondition is what the last scan saw of the thing that a flaw is in, as a condition. ok is
// false when it says nothing for this finding.
func useCondition(f Finding) (c AppliesCondition, ok bool) {
	if f.InUse == nil || !useAsked(f.Shown()) {
		return c, false
	}
	c = AppliesCondition{State: ConditionNotRead, Needs: "It is used here", Read: Visible(f.InUse.Words(), 160), Use: true}
	ofKernel := f.InUse.How == model.HowLoaded || f.InUse.How == model.HowBuiltIn || f.InUse.How == model.HowLoadable || f.InUse.How == model.HowNotLoaded
	if ofKernel {
		c.Needs = "This kernel uses the part"
	}
	switch state := f.InUse.StateOf(); answerOfUse(state) {
	case AnswerNotInUse:
		c.State, c.Proven, c.Word, c.Needs = ConditionNotThere, true, AnswerNotInUse, "This kernel has the part"
		return c, true
	case AnswerOnlyIf:
		if c.State, c.Short = ConditionNotThere, "somebody starts it"; ofKernel {
			c.Short = "the kernel loads the part"
		}
		return c, useOpen(f.Shown(), f.Basis)
	default:
		if state == model.UseNow {
			c.State = ConditionThere
			return c, true
		}
		return c, f.Shown() != model.VerdictExposed // its own conditions were all read
	}
}

// AnswerOf is what Judge says about a finding, from the few things that the store can count
// by: the shown verdict, whether the detection is proven (ProvenBy), what decided, whether
// everything was read, and what the scan saw in use. A test holds both against each other.
func AnswerOf(shown model.Verdict, proven bool, basis model.Basis, allRead bool, use model.UseState) Answer {
	if !useAsked(shown) {
		return AnswerNotChecked
	}
	says := answerOfUse(use)
	switch {
	case shown == model.VerdictAffectedNotExposed && proven:
		return wordOf(basis)
	case says == AnswerNotInUse, says == AnswerOnlyIf && useOpen(shown, basis):
		return says
	}
	switch shown {
	case model.VerdictExposed:
		if !allRead { // a setting can stand in the way, and nobody could look
			return AnswerNotChecked
		}
		return AnswerYes
	case model.VerdictAffectedNotExposed:
		return AnswerOnlyIf
	}
	return AnswerNotChecked
}

// Answer is the answer for the finding.
func (f Finding) Answer() Answer {
	return AnswerOf(f.Shown(), ProvenBy(f.Tier, f.Reviewed), f.Basis, len(f.MissingFacts) == 0, f.InUse.StateOf())
}

// NotReadOf are the facts that keep a question about a result open: those of its verdict,
// and those of a setting that could have prevented an exposure. The scanner calls a flaw
// exposed when it could not read such a setting, and says so in a note.
func NotReadOf(r *model.Finding) []string {
	var out []string
	if len(r.MissingFacts) > 0 {
		out = slices.Clone(r.MissingFacts)
	}
	if r.Verdict != model.VerdictExposed {
		return out
	}
	for _, note := range r.Notes {
		rest, ok := strings.CutPrefix(note, "mitigation ")
		id, _, unread := strings.Cut(rest, " could not be evaluated")
		if !ok || !unread {
			continue
		}
		missing, _ := r.MitigationUndecided(id)
		if len(missing) == 0 {
			missing = []string{id}
		}
		for _, path := range missing {
			if !slices.Contains(out, path) {
				out = append(out, path)
			}
		}
	}
	return out
}

// ProvenBy reports whether a detection has shown in the lab that its condition shuts the flaw
// out, and a person has read it. Anything less is "Only if".
func ProvenBy(tier model.Tier, reviewed bool) bool { return tier == model.TierT1 && reviewed }

// wordOf is the word for a proven condition that is not there. A mitigation is a setting that
// stands in the way. A precondition says that the part with the flaw is used at all.
func wordOf(basis model.Basis) Answer {
	if basis == model.BasisMitigationApplied {
		return AnswerProtected
	}
	return AnswerNotInUse
}

// ConditionsOf are the conditions of a finding, in the order of a page. The first one is
// always the version. account is the one that the scanner signs in with, for the command
// that lets it read a file.
func ConditionsOf(f Finding, r *model.Finding, det *model.Detection, account string) (list []AppliesCondition, versionIsAll bool) {
	version := AppliesCondition{State: ConditionThere, Needs: "The fix is missing", Read: f.InstalledVersion, Code: true}
	proven := ProvenBy(f.Tier, f.Reviewed)
	switch f.Fix.Kind {
	case FixNone, FixUnknown:
		version.Needs = "There is no fix yet"
	case FixSetting:
		version.Needs = "The version has the flaw"
	case FixRestart:
		version.Needs = "The old version still runs"
	case FixStop:
		version.Needs = "It still runs, and its package is gone"
	case FixRelease:
		version.Needs, version.Read, version.Code = "It gets no security fixes any more", cmp.Or(f.Package, f.OS), false
		return []AppliesCondition{version}, true
	}
	switch f.Shown() {
	case model.VerdictVersionUnknown:
		version.State, version.Needs = ConditionNotRead, "The version has the flaw"
		if why := WhyNotCompared(r); why != "" {
			version.Read, version.Code, version.Short = strings.TrimSuffix(why, "."), false, "The version could not be compared"
		}
		switch f.Fix.Kind { // the reason is what is left to do, also where only one line of it stands
		case FixRestart:
			version.Short = "The update is installed, the old version still runs"
		case FixStop:
			version.Short = "The package is gone, and its program still runs"
		}
		return []AppliesCondition{version}, false
	case model.VerdictPotential:
		version.Needs = "The version has the flaw"
		return []AppliesCondition{version, {State: ConditionNotRead, Needs: "The package has no fix of its own", Read: "Only seen from outside"}}, false
	}
	list = []AppliesCondition{version}
	used, hasUse := useCondition(f)
	if hasUse {
		defer func() { list = append(list, used) }()
	}
	if r == nil || f.Origin == OriginFeed {
		return list, false
	}

	chain := ChainOf(r, det, f.OS)
	for _, l := range chain.Links {
		if l.Kind == LinkVersion || l.Outcome == ChainNone {
			continue
		}
		if l.Kind == LinkMitigation && f.Verdict == model.VerdictExposed { // there can be several of them
			l.Outcome, l.Missing = ChainOpen, f.MissingFacts
			if len(f.MissingFacts) > 0 {
				l.Outcome = ChainUnknown
			}
		}
		c := AppliesCondition{Proven: proven, Needs: l.Needs(), Word: AnswerNotInUse}
		if c.Read, c.Code = l.ReadText(det); l.Kind == LinkMitigation {
			c.Word = AnswerProtected
		}
		switch l.Outcome {
		case ChainStops:
			c.State = ConditionNotThere
			if l.Kind == LinkMitigation {
				c.Keep = settingOf(det, r)
			}
		case ChainUnknown:
			c.State, c.Code = ConditionNotRead, false
			missing, notSet := l.unread()
			if c.Read = NotReadText(missing); notSet != "" {
				c.Read = Visible(asWritten(factName(notSet), det)+" is not set in "+factFile(notSet)+". What counts then is not known", 160)
			}
			c.Command = commandToRead(missing, account)
		default:
			c.State = ConditionThere
		}
		list = append(list, c)
	}
	// A detection without a condition says that no setting matters.
	return list, len(list) == 1 && f.Verdict == model.VerdictExposed
}

// Needs is the link as something that the flaw takes.
func (l ChainLink) Needs() string {
	if l.Kind == LinkMitigation {
		if l.Outcome == ChainStops {
			return cmp.Or(firstSentence(l.Short), "No setting stands in the way")
		}
		return "No setting stands in the way"
	}
	if l.Outcome == ChainHolds && l.Short != "" {
		return firstSentence(l.Short)
	}
	return cmp.Or(firstSentence(l.Text), "The part with the flaw is used")
}

// firstSentence is the begin of a text of a detection, for a line in a list.
func firstSentence(s string) string {
	if i := strings.Index(s, ". "); i > 0 {
		s = s[:i]
	}
	if i := strings.Index(s, " ("); i > 20 {
		s = s[:i]
	}
	for _, begin := range []string{"True when ", "True if "} { // a description of the expression
		if rest, ok := strings.CutPrefix(s, begin); ok && rest != "" {
			s = strings.ToUpper(rest[:1]) + rest[1:]
		}
	}
	return Visible(strings.TrimSuffix(strings.TrimSpace(s), "."), 160)
}

// ReadText is what was read for the link, at most two things. code is true when they are
// settings as they stand on the machine. What decided comes first: what is there for a
// condition that holds, and what is not for one that does not.
func (l ChainLink) ReadText(det *model.Detection) (text string, code bool) {
	type read struct {
		text string
		code bool
	}
	var first, rest []read
	for _, r := range l.Reads {
		value := strings.TrimSpace(r.Value)
		if value == "" { // nobody knows what stands there
			continue
		}
		is := value != "false" && value != "not set"
		x := read{}
		if x.text, x.code = factSays(r.Path, value, is, det); x.text == "" {
			continue
		}
		if is == (l.Outcome != ChainStops) || l.Kind == LinkMitigation {
			first = append(first, x)
		} else {
			rest = append(rest, x)
		}
	}
	if len(first) == 0 {
		first = rest
	}
	var out []string
	code = len(first) > 0
	for _, x := range first[:min(len(first), 2)] {
		out, code = append(out, x.text), code && x.code
	}
	return Visible(strings.Join(out, ", "), 120), code
}

var portInside = regexp.MustCompile(`\b(\d{1,5})\b`)

// factSays is one fact in words: "sshd runs", "Port 631 is open", "LoginGraceTime 120".
func factSays(path, value string, is bool, det *model.Detection) (text string, code bool) {
	say := func(yes, no string) (string, bool) {
		if is {
			return yes, false
		}
		return no, false
	}
	kind, rest, _ := strings.Cut(path, ".")
	switch {
	case kind == "unit" && strings.HasSuffix(rest, ".enabled"):
		name := strings.TrimSuffix(strings.TrimSuffix(rest, ".enabled"), ".service")
		return say(name+" is set to start", name+" does not start by itself")
	case kind == "unit" && strings.HasSuffix(rest, ".active"):
		name := strings.TrimSuffix(strings.TrimSuffix(rest, ".active"), ".service")
		return say(name+" runs", name+" does not run")
	case kind == "proc" && strings.HasSuffix(rest, ".running"):
		name := strings.TrimSuffix(rest, ".running")
		return say(name+" runs", name+" does not run")
	case strings.HasPrefix(path, "listening("):
		if port := portInside.FindString(strings.TrimPrefix(path, "listening(")); port != "" {
			return say("Port "+port+" is open", "Port "+port+" is not open")
		}
	}
	name := factName(path)
	if open := strings.Index(path, "("); open > 0 { // a question to a file: nginx_has("mp4")
		name = strings.Trim(path[open:], `()"\\' `)
	}
	name = asWritten(name, det)
	switch {
	case !is:
		return name + " is not set", true
	case value == "true" || value == "set":
		return name, true
	}
	return name + " " + value, true
}

// asWritten is the name of a setting with the letters that the detection uses for it. The
// scanner reads all of them in small ones.
func asWritten(name string, det *model.Detection) string {
	if det == nil || name == "" {
		return name
	}
	texts := []string{det.Title, det.Summary}
	for _, m := range det.Mitigations {
		texts = append([]string{m.Setting, m.Description}, texts...)
	}
	if det.Exposure != nil {
		texts = append(texts, det.Exposure.Description)
	}
	word := regexp.MustCompile(`(?i)\b` + regexp.QuoteMeta(name) + `\b`)
	for _, t := range texts {
		if x := word.FindString(t); x != "" && x != name {
			return x
		}
	}
	return name
}

// NotReadText names the facts that could not be read.
func NotReadText(missing []string) string {
	if len(missing) == 0 {
		return "Could not be read"
	}
	first := max(0, slices.IndexFunc(missing, func(path string) bool { return factFile(path) != "" })) // the one that ReadCommand opens
	return Visible(notRead(missing[first]), 160)
}

// unread are the missing facts of a link that nobody could read. The scanner names the file
// of a setting as missing, too, when it has read the file and the setting is not in it: what
// counts then depends on a default or on another place. Nothing has to be opened for that
// one, and notSet names it when it is all that is missing.
func (l ChainLink) unread() (missing []string, notSet string) {
	for _, path := range l.Missing {
		i := slices.IndexFunc(l.Reads, func(r ChainRead) bool {
			return r.Value == "not set" && factFile(r.Path) != "" && (r.Path == path || strings.HasPrefix(r.Path, path+"."))
		})
		if i < 0 {
			missing = append(missing, path)
		} else if notSet == "" {
			notSet = l.Reads[i].Path
		}
	}
	if len(missing) > 0 {
		notSet = ""
	}
	return missing, notSet
}

// notRead says in words that one fact could not be read.
func notRead(path string) string {
	if file := factFile(path); file != "" {
		return file + " could not be opened"
	}
	kind, rest, _ := strings.Cut(path, ".")
	name, _, _ := strings.Cut(rest, ".")
	switch {
	case kind == "instances" && name != "", kind == "proc" && name != "":
		return "Whether " + name + " runs, and with which settings, could not be read"
	case kind == "unit" && rest != "":
		rest = strings.TrimSuffix(strings.TrimSuffix(rest, ".enabled"), ".active")
		return "Whether " + strings.TrimSuffix(rest, ".service") + " starts by itself could not be read"
	case strings.HasPrefix(path, "listening"), kind == "ports":
		return "The open ports could not be read"
	case kind == "sysctl" && rest != "":
		return rest + " could not be read"
	}
	return factName(path) + " could not be read"
}

// factFile is the file behind a fact that stands for one: kv./etc/ssh/ssh_config.x.
func factFile(path string) string {
	for _, prefix := range []string{"kv.", "ini.", "jsonconf.", "yamlconf.", "xmlconf."} {
		if rest, ok := strings.CutPrefix(path, prefix); ok && strings.HasPrefix(rest, "/") {
			if i := strings.LastIndex(rest, "."); i > strings.LastIndex(rest, "/") {
				return rest[:i]
			}
			return rest
		}
	}
	if strings.HasPrefix(path, "sshd.") {
		return "/etc/ssh/sshd_config"
	}
	return ""
}

func commandToRead(missing []string, account string) string {
	for _, path := range missing {
		if file := factFile(path); file != "" {
			return ReadCommand(account, file)
		}
	}
	return ""
}

// settingOf is what has to stay as it is, when it stands in the way now.
func settingOf(det *model.Detection, r *model.Finding) string {
	if det == nil {
		return ""
	}
	for _, m := range det.Mitigations {
		if m.Setting != "" && (len(r.MitigationsApplied) == 0 || slices.Contains(r.MitigationsApplied, m.ID)) {
			return m.Setting
		}
	}
	return ""
}

// AnswerCounts is how many different flaws have each answer. A flaw on several machines
// stands under its most urgent one.
type AnswerCounts struct {
	Yes        int `json:"yes"`
	NotChecked int `json:"not_checked"`
	OnlyIf     int `json:"only_if"`
	Protected  int `json:"protected"`
	NotInUse   int `json:"not_in_use"`
}

func (c *AnswerCounts) field(a Answer) *int {
	return [...]*int{&c.Yes, &c.NotChecked, &c.OnlyIf, &c.Protected, &c.NotInUse}[a.Place()-1]
}

// Add counts n flaws with an answer.
func (c *AnswerCounts) Add(a Answer, n int) { *c.field(a) += n }

// Get is the number for an answer.
func (c AnswerCounts) Get(a Answer) int { return *c.field(a) }

// Total is the number of flaws.
func (c AnswerCounts) Total() int { return c.Yes + c.NotChecked + c.OnlyIf + c.Protected + c.NotInUse }

// Answer is the most urgent one.
func (c AnswerCounts) Answer() Answer {
	for _, a := range Answers() {
		if c.Get(a) > 0 {
			return a
		}
	}
	return AnswerNotChecked
}
