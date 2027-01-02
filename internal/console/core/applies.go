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
	// Why is one short reason: "LoginGraceTime 0". It is "" when the word says it all.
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

// Explain is the answer of the last scan with its conditions. They are the reason of this
// answer and never of another one.
func Explain(f Finding, conditions []AppliesCondition) AppliesHere {
	out := AnswerOfLines(conditions)
	if answer := f.Answer(); out.Answer != answer || f.Applies != nil && (f.Origin == OriginFeed || f.Applies.Tried()) {
		out.Answer, out.Why = answer, ""
		if f.Applies != nil {
			out.Why = Visible(model.PlainRead(f.Applies.Why), 160)
		}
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
			c.Read = NotReadText(l.Missing)
			c.Command = commandToRead(l.Missing, account)
		default:
			c.State = ConditionThere
		}
		if r.Automatic != nil { // the words of a check that nobody has read stand on its own page alone
			if c.Keep = ""; c.State == ConditionNotThere {
				c.State = ConditionNotRead
			}
			if l.Kind != LinkMitigation {
				c.Needs = "What an automatic check looks for"
			}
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
		if by < 0 || one[by].Shape == model.ShapeCheck && (told || state == ConditionThere) {
			continue
		}
		c := one[by]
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
	word, _, _ := strings.Cut(s, " ")
	if !lower || len(word) < 2 || strings.ToLower(word[1:]) != word[1:] { // QEMU, IPv6
		return s
	}
	return strings.ToLower(s[:1]) + s[1:]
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
