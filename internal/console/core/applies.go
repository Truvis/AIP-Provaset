package core

import (
	"cmp"
	"slices"
	"strings"

	"provaset/internal/model"
)

// Does a flaw apply on a machine? The version of a package says that the flaw is there.
// Whether somebody can get at it is decided by more: a setting, a program that runs, a
// part that is built in, a person who opens something. Each of these is a condition, and
// the conditions of a flaw on one machine give one of five answers.
//
// One place makes the answer: model.Decide. The scanner asks it at the end of a scan, when
// it knows everything (internal/applies): what a detection looked at, what the files of the
// content say that the flaw takes, and what the machine has in use. The store keeps what it
// said, lists count by it, and no page makes another one. This file says it to a person: the
// conditions in the order of a page, each with what was read, and the short reason.
//
// No answer closes a flaw, hides it, lowers its rating or changes its verdict. Only a scan
// that reads the repaired version ends it.

// Answer says whether a flaw applies on a machine.
type Answer = model.Answer

const (
	AnswerYes        = model.AnswerYes
	AnswerNotChecked = model.AnswerNotChecked
	AnswerOnlyIf     = model.AnswerOnlyIf
	AnswerProtected  = model.AnswerProtected
	AnswerNotInUse   = model.AnswerNotInUse
)

// Answers returns every answer, the most urgent first. The store keeps the place in this
// list, from 1.
func Answers() []Answer { return model.Answers() }

// AnswerAt is the answer with a number.
func AnswerAt(place int) Answer { return model.AnswerAt(place) }

// AnswerCounts is how many different flaws have each answer. A flaw on several machines
// stands under its most urgent one.
type AnswerCounts = model.AnswerCounts

// ConditionState says what the machine told about a condition.
type ConditionState = model.ConditionState

const (
	ConditionThere    = model.ConditionThere
	ConditionNotThere = model.ConditionNotThere
	ConditionNotRead  = model.ConditionNotRead
	ConditionPerson   = model.ConditionPerson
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
	// ShutBy is a step that shuts the flaw out before the update is there, and that is proven.
	// What stands between backticks is for the machine: "`install sctp /bin/false` in
	// /etc/modprobe.d". Without them all of it is.
	ShutBy string `json:"shut_by,omitempty"`
	// Command lets the scanner read what it could not.
	Command string `json:"command,omitempty"`
	// Short is the reason in a few words, for a list. Without it Read stands there.
	Short string `json:"-"`
}

// AppliesHere is the answer for one flaw on one machine, as a page shows it.
type AppliesHere struct {
	Answer Answer `json:"answer"`
	// Why is one short reason: "LoginGraceTime 0". Behind "Only if" it reads on after the word:
	// "LoginGraceTime is not 0 for every ssh server (read: LoginGraceTime 0)". It is "" when the word
	// says it all.
	Why        string             `json:"why,omitempty"`
	Conditions []AppliesCondition `json:"conditions,omitempty"`
	// Needs says what somebody needs to use the flaw, as its reader wrote it down. It is about
	// the flaw and not about the machine.
	Needs string `json:"needs,omitempty"`
}

// Answer is the answer for the finding, as the last scan gave it. What no scan has answered
// yet is "not checked".
func (f Finding) Answer() Answer { return f.Applies.AnswerOf() }

// AnswerOfLines is what model.Decide says about conditions in the form of a page, with the
// reason. A page shows the answer of the scan (Explain), and a test holds both together.
func AnswerOfLines(conditions []AppliesCondition) AppliesHere {
	takes := make([]model.Taken, len(conditions))
	for i, c := range conditions {
		takes[i] = model.Taken{State: c.State, Proven: c.Proven, Word: c.Word}
	}
	out := AppliesHere{Conditions: conditions}
	var by int
	if out.Answer, by = model.Decide(takes); by >= 0 {
		c := conditions[by]
		out.Why = cmp.Or(c.Short, c.Read, c.Needs)
		if out.Answer == AnswerOnlyIf && c.State == ConditionNotThere {
			// What would have to be so, and never what is so: that is what protects.
			if out.Why = model.Lower(c.Needs); c.Read != "" {
				out.Why += " (read: " + c.Read + ")"
			}
		}
	} else if out.Answer == AnswerYes && len(conditions) > 1 { // behind the version: what somebody can change, and else the last thing that was read
		rest := conditions[1:]
		c := rest[len(rest)-1]
		if i := slices.IndexFunc(rest, func(c AppliesCondition) bool { return c.ShutBy != "" }); i >= 0 {
			c = rest[i]
		}
		out.Why = cmp.Or(c.Short, c.Read)
	}
	return out
}

// leftToDo is the reason of a flaw whose update is installed: the scan could not compare the
// version, because two of them are there, and what is left to do says more.
func leftToDo(f Finding) string {
	if f.Shown() == model.VerdictVersionUnknown {
		switch f.Fix.Kind {
		case FixRestart:
			return "The update is installed, the old version still runs"
		case FixStop:
			return "The package is gone, and its program still runs"
		}
	}
	return ""
}

// Explain is the answer of the last scan with its conditions. The reason is the sentence of the
// scan too: the report, the API and every page say the same one. Only a finding from before the
// scans had a reason gets the one of its lines.
func Explain(f Finding, conditions []AppliesCondition) AppliesHere {
	out := AnswerOfLines(conditions)
	answer, why := f.Answer(), ""
	if f.Applies != nil {
		why = Visible(model.PlainRead(f.Applies.Why), 200)
	}
	why = cmp.Or(leftToDo(f), why)
	if out.Answer != answer || why != "" {
		out.Answer, out.Why = answer, why
	}
	return out
}

// NotReadOf are the facts that keep a question about a result open.
func NotReadOf(r *model.Finding) []string { return r.NotRead() }

// ProvenBy reports whether a detection has shown in the lab that its condition shuts the flaw
// out, and a person has read it. Anything less is "Only if".
func ProvenBy(tier model.Tier, reviewed bool) bool { return tier == model.TierT1 && reviewed }

// ConditionsOf are the conditions of a finding, in the order of a page. The first one is
// always the version. account is the one that the scanner signs in with, for the command
// that lets it read a file. taken are the conditions that the scan put together for its
// answer, from the contents of the machine (MachineContents.Taken), nil when nobody asks for
// them. A detection says better itself what it looked at.
func ConditionsOf(f Finding, r *model.Finding, det *model.Detection, account string, taken [][]model.ConditionRead) (list []AppliesCondition) {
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
		return []AppliesCondition{version}
	}
	switch f.Shown() {
	case model.VerdictVersionUnknown:
		version.State, version.Needs = ConditionNotRead, "The version has the flaw"
		if why := WhyNotCompared(r); why != "" {
			version.Read, version.Code, version.Short = strings.TrimSuffix(why, "."), false, "The version could not be compared"
		}
		version.Short = cmp.Or(leftToDo(f), version.Short)
		return []AppliesCondition{version}
	case model.VerdictPotential:
		version.Needs = "The version has the flaw"
		return []AppliesCondition{version, {State: ConditionNotRead, Needs: "The package has no fix of its own", Read: "Only seen from outside"}}
	}
	list = []AppliesCondition{version}
	if f.Applies == nil {
		defer func() {
			list = append(list, AppliesCondition{State: ConditionNotRead, Needs: "What else it takes", Read: "No scan has asked yet"})
		}()
	}
	told := len(list)
	defer func() { list = append(list, takenOf(f, taken, len(list) > told)...) }()
	if r == nil || f.Origin == OriginFeed {
		return list
	}
	if r.Automatic != nil { // the scan has put its condition among taken, in the words that may stand here
		more := takenOf(f, taken, false)
		for i := range more {
			if more[i].State == ConditionNotRead && strings.HasPrefix(more[i].Needs, model.UnreadTitle) {
				more[i].Command = commandToRead(r.MissingFacts, account)
			}
		}
		taken = nil
		return append(list, more...)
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
				c.Read = Visible(model.NotSetWords(notSet, det), 160)
			}
			c.Command = commandToRead(missing, account)
		default:
			c.State = ConditionThere
		}
		list = append(list, c)
	}
	return list
}

// takenOf are the conditions of the scan in the form of a page. told says that the detection
// has said already what it looked at.
//
// What is proven is so for this answer: a flaw that one reader alone has read is never shut
// out (internal/applies), and then no line may look as if it was.
func takenOf(f Finding, taken [][]model.ConditionRead, told bool) (out []AppliesCondition) {
	shut := !f.Answer().Counts()
	for _, one := range taken {
		state, proven, by := model.StateOf(one)
		if by < 0 || one[by].Shape == model.ShapeCheck && (told || state == ConditionThere) && !strings.HasPrefix(one[by].Asks, model.UnreadTitle) {
			continue
		}
		c := one[by]
		if c.Shape == model.ShapeCheck && state == ConditionThere && c.Asks == model.UnreadTitle+model.VersionHasIt {
			continue // the line about the version says it, and the answer says whose word it is
		}
		if c.Shape == model.ShapeTried {
			continue // a page shows the tests themselves (Grounds.TriedFor)
		}
		x := AppliesCondition{State: state, Proven: proven && shut}
		if open := func(y model.ConditionRead) bool { return y.State != ConditionNotThere }; state == ConditionThere && c.Proven && !slices.ContainsFunc(one[by+1:], open) && !slices.ContainsFunc(one[:by], open) {
			x.ShutBy = Visible(c.ShutBy, 200) // no other way is left open then
		}
		var asks []string
		for _, y := range one { // one of them is enough
			if text := lowerFirst(model.PlainRead(y.Asks), len(asks) > 0); !slices.Contains(asks, text) {
				asks = append(asks, text)
			}
		}
		x.Needs = Visible(strings.TrimSuffix(strings.Join(asks, ", or "), "."), 200)
		x.Read, x.Code = ReadText(c.Read)
		if state == ConditionPerson { // the line says it already
			x.Read, x.Code = "", false
		}
		if state == ConditionNotThere {
			x.Keep = keepText(c.Keep)
			if x.Proven {
				x.Word = f.Answer()
			}
		}
		out = append(out, x)
	}
	return out
}

func lowerFirst(s string, lower bool) string {
	if !lower {
		return s
	}
	return model.Lower(s)
}

// ReadText is what was read about a condition. code is true when all of it stands there as on the machine.
func ReadText(s string) (text string, code bool) {
	inner, begins := strings.CutPrefix(s, "`")
	inner, ends := strings.CutSuffix(inner, "`")
	code = begins && ends && !strings.Contains(inner, "`")
	return Visible(strings.TrimSuffix(model.PlainRead(s), "."), 160), code
}

// keepText is the setting alone of "Keep `kernel.unprivileged_bpf_disabled 2`."
func keepText(s string) string {
	if parts := strings.Split(s, "`"); len(parts) == 3 {
		return Visible(parts[1], 200)
	}
	return ""
}

// Needs is the link as something that the flaw takes. It says the same whether it is so or not:
// the mark in front of it and what was read tell that.
func (l ChainLink) Needs() string {
	text := cmp.Or(l.Takes, firstSentence(l.Text), "The part with the flaw is used")
	if l.Kind == LinkMitigation {
		text = cmp.Or(l.Takes, "No setting stands in the way")
	} else if l.Outcome == ChainHolds && l.Short != "" {
		text = firstSentence(l.Short)
	}
	return Visible(text, 160)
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
// settings as they stand on the machine. The scanner makes its reason with the same words.
func (l ChainLink) ReadText(det *model.Detection) (text string, code bool) {
	reads := make([]model.FactValue, len(l.Reads))
	for i, r := range l.Reads {
		reads[i] = model.FactValue{Path: r.Path, Value: r.raw}
		if r.raw == nil && r.Value != "" {
			reads[i].Value = r.Value
		}
	}
	decided := model.DecidedThere
	switch {
	case l.Kind == LinkMitigation:
		decided = model.DecidedAll
	case l.Outcome == ChainStops:
		decided = model.DecidedAbsent
	}
	text, code = model.SayRead(reads, det, decided)
	return Visible(text, 120), code
}

// NotReadText names the facts that could not be read.
func NotReadText(missing []string) string { return Visible(model.NotReadText(missing), 160) }

// unread are the missing facts of a link that nobody could read. The scanner names the file
// of a setting as missing, too, when it has read the file and the setting is not in it: what
// counts then depends on a default or on another place. Nothing has to be opened for that
// one, and notSet names it when it is all that is missing.
func (l ChainLink) unread() (missing []string, notSet string) {
	for _, path := range l.Missing {
		i := slices.IndexFunc(l.Reads, func(r ChainRead) bool {
			return r.Value == "not set" && model.FactFilePath(r.Path) != "" && (r.Path == path || strings.HasPrefix(r.Path, path+"."))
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

func commandToRead(missing []string, account string) string {
	for _, path := range missing {
		if file := model.FactFilePath(path); file != "" {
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
