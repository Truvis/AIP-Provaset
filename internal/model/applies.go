package model

import (
	"fmt"
	"slices"
	"strings"
)

// Does a flaw apply on this machine? (docs/SPEC.md section 5.6)
//
// The version of a package says that a flaw is there. Whether somebody can get at it is
// decided by more: how the program was built, a setting, a device, an account, a person who
// opens something hostile. Each of these is a condition. The content says which ones a flaw
// takes, the machine is asked, and both together give one of five answers.
//
// No answer closes a flaw, hides it, lowers its rating or changes its verdict. Only the
// repaired version ends it.

// Answer says whether a flaw applies on one machine.
type Answer string

const (
	// AnswerYes: everything that the flaw takes is there.
	AnswerYes Answer = "yes"
	// AnswerNotChecked: something could not be read, or nobody has read the flaw yet. It counts
	// like AnswerYes.
	AnswerNotChecked Answer = "not_checked"
	// AnswerOnlyIf: something more has to happen that the machine cannot show, or what shuts
	// the flaw out was read and nobody has proven that it does.
	AnswerOnlyIf Answer = "only_if"
	// AnswerProtected: a setting of the machine shuts it out. It was read on this machine, and
	// that it does so is proven.
	AnswerProtected Answer = "protected"
	// AnswerNotInUse: the part with the flaw is not built, not installed, or its device is not
	// there. It was read on this machine and is proven too.
	AnswerNotInUse Answer = "not_in_use"
)

// Answers returns every answer, the most urgent first.
func Answers() []Answer {
	return []Answer{AnswerYes, AnswerNotChecked, AnswerOnlyIf, AnswerProtected, AnswerNotInUse}
}

// Or returns the answer, AnswerNotChecked for one that is not known.
func (a Answer) Or() Answer {
	if slices.Contains(Answers(), a) {
		return a
	}
	return AnswerNotChecked
}

// Counts reports whether a flaw with this answer counts for the severity of its entry.
func (a Answer) Counts() bool {
	a = a.Or()
	return a != AnswerProtected && a != AnswerNotInUse
}

// Place is the number of the answer in Answers, from 1. The store of the console keeps it.
func (a Answer) Place() int { return slices.Index(Answers(), a.Or()) + 1 }

// AnswerAt is the answer with a number, AnswerNotChecked for one that is none.
func AnswerAt(place int) Answer {
	if all := Answers(); place >= 1 && place <= len(all) {
		return all[place-1]
	}
	return AnswerNotChecked
}

// Rank is higher for the more urgent answer.
func (a Answer) Rank() int { return len(Answers()) + 1 - a.Place() }

// Word is the answer as a person reads it.
func (a Answer) Word() string {
	return map[Answer]string{AnswerYes: "Yes", AnswerNotChecked: "Not checked", AnswerOnlyIf: "Only if", AnswerProtected: "Protected", AnswerNotInUse: "Not in use"}[a.Or()]
}

// Taken is one thing that a flaw takes on one machine, with everything that decides about
// the answer. Where one of several conditions is enough, they are one of these (StateOf).
type Taken struct {
	State ConditionState
	// Proven is true when somebody has shown that the flaw is shut out without it, and Word is
	// what the answer is called then: AnswerProtected for a setting, AnswerNotInUse for a part
	// that is not here. Without one of these two words a proof is none.
	Proven bool
	Word   Answer
	// Answered is set when the flaw itself has answered to a harmless test: the test got
	// through, nobody doubts who answered, and the flaw needs nothing but the version and this
	// (docs/REAL_TESTS.md section 6).
	Answered Trial
}

// TriedBy says who has read a real test that got through.
type TriedBy string

const (
	TriedReviewed  TriedBy = "reviewed"  // a person
	TriedAutomatic TriedBy = "automatic" // nobody
)

// Trial says who has read the test that a flaw has answered to.
type Trial int

const (
	TrialNone   Trial = iota
	TrialUnread       // nobody: a program made it
	TrialRead         // a person
)

// Decide is the one place that makes an answer, for the scanner and for the console. What
// knows a condition (the files of the content, the look at what is in use, a detection, a
// real test) fills in a Taken and nothing else. by is the one that decided, -1 for none.
//
// The first line that fits counts:
//
//	the flaw has answered to a harmless test that a person has read
//	                                   Yes, whatever a setting says
//	it has answered to one that nobody has read
//	                                   Yes, and Not checked when something is not there:
//	                                   one of the two is wrong, and nobody knows which
//	not there, and that is proven      Protected, or Not in use
//	not there, and nobody has shown it Only if
//	could not be read                  Not checked
//	somebody has to do something       Only if
//	everything is there                Yes
//
// That something else may be needed, which nobody has read, is a Taken that could not be read.
// So nothing at all is "not checked", and a version that has the flaw is not enough on its own.
// A test that did not get through, that was not sure, or that was not made is no Taken at all:
// it says nothing. And there is no way from a test to Protected or Not in use.
func Decide(takes []Taken) (a Answer, by int) {
	if len(takes) == 0 {
		return AnswerNotChecked, -1
	}
	if i := slices.IndexFunc(takes, func(t Taken) bool { return t.Answered == TrialRead }); i >= 0 {
		return AnswerYes, i
	}
	if i := slices.IndexFunc(takes, func(t Taken) bool { return t.Answered == TrialUnread }); i >= 0 {
		if slices.ContainsFunc(takes, func(t Taken) bool { return t.State == ConditionNotThere }) {
			return AnswerNotChecked, i
		}
		return AnswerYes, i
	}
	for _, line := range []struct {
		is   func(Taken) bool
		says func(Taken) Answer
	}{
		{func(t Taken) bool { return t.State == ConditionNotThere && t.Proven && !t.Word.Counts() }, func(t Taken) Answer { return t.Word }},
		{func(t Taken) bool { return t.State == ConditionNotThere }, func(Taken) Answer { return AnswerOnlyIf }},
		{func(t Taken) bool { return t.State != ConditionThere && t.State != ConditionPerson }, func(Taken) Answer { return AnswerNotChecked }},
		{func(t Taken) bool { return t.State == ConditionPerson }, func(Taken) Answer { return AnswerOnlyIf }},
	} {
		if i := slices.IndexFunc(takes, line.is); i >= 0 {
			return line.says(takes[i]), i
		}
	}
	return AnswerYes, -1
}

// StateOf puts conditions together of which one is enough: it is the most urgent state of
// them, by is the one that has it, and "not there" is proven when each of them is.
func StateOf(one []ConditionRead) (state ConditionState, proven bool, by int) {
	state, proven, by = ConditionNotRead, len(one) > 0, -1
	for _, want := range []ConditionState{ConditionThere, ConditionNotRead, ConditionPerson, ConditionNotThere} {
		if i := slices.IndexFunc(one, func(c ConditionRead) bool { return c.State == want }); i >= 0 {
			state, by = want, i
			break
		}
	}
	return state, proven && !slices.ContainsFunc(one, func(c ConditionRead) bool { return !c.Proven }), by
}

// Applies is the answer for one flaw on one machine.
type Applies struct {
	Answer Answer `json:"answer"`
	// Why is one short reason: "unprivileged_bpf_disabled 2".
	Why string `json:"why"`
	// Takes are the conditions, by their id in TargetReport.Conditions. All of them have to be
	// there. In an entry with several names one of them is enough.
	Takes [][]string `json:"takes,omitempty"`
	// Needs says in one sentence what somebody needs to use this flaw, as its reader wrote it
	// down. It is about the flaw and not about the machine, and "" when nobody has read it.
	Needs string `json:"needs,omitempty"`
	// Unread is true when the answer rests on a detection that no person has read, and would be
	// another one without it. Why says so too.
	Unread bool `json:"unread,omitempty"`
	// Checked is true when somebody has checked what its reader wrote. It stays in the scan: a
	// flaw with one reader alone is never shut out, so no step can be said to do so.
	Checked bool `json:"-"`
}

// VersionHasIt is the condition of a flaw that takes nothing but the version.
const VersionHasIt = "The version has the flaw"

// MaxWhy is the longest reason (schema/report.schema.json).
const MaxWhy = 200

// TriedPrefix begins the id of the condition that stands for a test which the flaw itself has
// answered to. The name of the door follows.
const TriedPrefix = "tried-"

// Tried reports whether such a test is one of its grounds.
func (a *Applies) Tried() bool {
	return a != nil && slices.ContainsFunc(a.Takes, func(names []string) bool { return len(names) == 1 && strings.HasPrefix(names[0], TriedPrefix) })
}

// AnswerOf returns the answer, AnswerNotChecked for nil.
func (a *Applies) AnswerOf() Answer {
	if a == nil {
		return AnswerNotChecked
	}
	return a.Answer.Or()
}

// ConditionState says what the machine told about a condition.
type ConditionState string

const (
	ConditionThere    ConditionState = "there"
	ConditionNotThere ConditionState = "not_there"
	// ConditionNotRead: the machine did not tell, or nobody has written down what to ask.
	ConditionNotRead ConditionState = "not_read"
	// ConditionPerson: somebody has to do something, and no reading of a machine can show it.
	ConditionPerson ConditionState = "person"
)

// ConditionStates returns every state.
func ConditionStates() []ConditionState {
	return []ConditionState{ConditionThere, ConditionNotThere, ConditionNotRead, ConditionPerson}
}

// Mark is the sign in front of a condition.
func (s ConditionState) Mark() string {
	switch s {
	case ConditionThere:
		return "✓"
	case ConditionNotThere:
		return "✗"
	}
	return "?"
}

// Reasons of "not checked" when something that no person has read says yes, and what was read on
// the machine says no.
const (
	WhyTestAgainst  = "A test that no person has read got in, and what was read says no"
	WhyCheckAgainst = "A check that no person has read says yes, and what was read says no"
)

// ConditionRead is one thing that flaws take, and what this machine says about it.
type ConditionRead struct {
	ID    string `json:"id"`
	Shape string `json:"shape"`
	// Asks is the condition as a statement: "Accounts may load BPF programs".
	Asks string `json:"asks"`
	// Read is what was read: "`kernel.unprivileged_bpf_disabled 2`". When nothing could be read
	// it says why.
	Read  string         `json:"read,omitempty"`
	State ConditionState `json:"state"`
	// Means says in a sentence what follows.
	Means string `json:"means,omitempty"`
	// Proven is true when somebody has shown, in a lab or by code, that the flaw is shut out
	// without the condition.
	Proven bool `json:"proven"`
	// ShutBy is how to shut it, when it is there, and Keep what has to stay as it is, when it
	// is not.
	ShutBy string `json:"shut_by,omitempty"`
	Keep   string `json:"keep,omitempty"`
	// Tried says that a real test went through it, and who has read the test. Read is then
	// what the test says.
	Tried TriedBy `json:"tried,omitempty"`
	// Value is what was read about the setting itself, when a real test went through the door.
	// The history compares it: that the door was open says nothing about what somebody changed.
	Value string `json:"value,omitempty"`
	// Flaws is how many findings of this machine take it.
	Flaws int `json:"flaws"`
}

// Setting reports whether the condition was read and can change on the machine, so that the
// history can say from what to what.
func (c ConditionRead) Setting() bool {
	return (c.State == ConditionThere || c.State == ConditionNotThere) && !slices.Contains([]string{ShapeInUse, ShapeCheck, ShapeNotSorted, ShapePerson, ShapeTried}, c.Shape)
}

// ChangedFrom reports whether somebody has changed it between two scans. Of a setting every
// other value counts. Of the rest only that it has come or gone: whether a part of the kernel is
// loaded or can be loaded by an account changes from hour to hour and says nothing new. What a
// real test says is no setting, and a test that could not run this time has changed nothing. The
// value that was read beside a test is compared like any other one.
func (c ConditionRead) ChangedFrom(old ConditionRead) bool {
	value := strings.HasSuffix(c.Shape, "-setting")
	switch {
	case c.Shape != old.Shape:
		return false
	case c.Tried != "" || old.Tried != "":
		was, _ := old.ValueRead()
		is, _ := c.ValueRead()
		return value && was != "" && is != "" && was != is
	case !c.Setting() || !old.Setting():
		return false
	}
	return c.State != old.State || value && c.Read != old.Read
}

// ValueRead is what was read on the machine itself, also where a real test has the word. ok is
// false when nothing was.
func (c ConditionRead) ValueRead() (value string, ok bool) {
	switch {
	case c.Tried != "":
		return c.Value, c.Value != ""
	case c.Setting():
		return c.Read, c.Read != ""
	}
	return "", false
}

// Shapes of conditions that no line of the content has: the engine makes them itself.
const (
	// ShapeInUse is what a scan sees without knowing the flaw: a part of the kernel that is
	// loaded, or a program that runs.
	ShapeInUse = "in-use"
	// ShapeCheck is the condition of a single detection.
	ShapeCheck = "check"
	// ShapeNotSorted stands for what nobody has read about a flaw yet.
	ShapeNotSorted = "not-read-yet"
	// ShapePerson has no fact.
	ShapePerson = "person"
	// ShapeTried is a door that a real test went through, for a flaw of which the content does
	// not say more.
	ShapeTried = "tried"
)

// AnswerCounts is how many flaws have each answer. The sum is the number of flaws.
type AnswerCounts struct {
	Yes        int `json:"yes"`
	NotChecked int `json:"not_checked"`
	OnlyIf     int `json:"only_if"`
	Protected  int `json:"protected"`
	NotInUse   int `json:"not_in_use"`
}

func (c *AnswerCounts) field(a Answer) *int {
	switch a {
	case AnswerYes:
		return &c.Yes
	case AnswerOnlyIf:
		return &c.OnlyIf
	case AnswerProtected:
		return &c.Protected
	case AnswerNotInUse:
		return &c.NotInUse
	}
	return &c.NotChecked
}

// Add counts n flaws with an answer.
func (c *AnswerCounts) Add(a Answer, n int) { *c.field(a) += n }

// Set writes the number for an answer.
func (c *AnswerCounts) Set(a Answer, n int) { *c.field(a) = n }

// Get returns the number for an answer.
func (c AnswerCounts) Get(a Answer) int { return *c.field(a) }

// Merge adds the numbers of another one.
func (c *AnswerCounts) Merge(o AnswerCounts) {
	for _, a := range Answers() {
		*c.field(a) += o.Get(a)
	}
}

// Total is the sum.
func (c AnswerCounts) Total() int { return c.Counting() + c.Protected + c.NotInUse }

// Counting is the number of flaws that count for a severity.
func (c AnswerCounts) Counting() int { return c.Yes + c.NotChecked + c.OnlyIf }

// Answer is the most urgent answer that a flaw has.
func (c AnswerCounts) Answer() Answer {
	for _, a := range Answers() {
		if c.Get(a) > 0 {
			return a
		}
	}
	return AnswerNotChecked
}

// Short is the answer for a thing to fix: "Yes, 106 of 778".
func (c AnswerCounts) Short() string {
	a, n := c.Answer(), c.Total()
	if n < 2 {
		return a.Word()
	}
	return fmt.Sprintf("%s, %d of %d", a.Word(), c.Get(a), n)
}

// ShutBy is one step that shuts flaws out, and how many of an entry.
type ShutBy struct {
	// Do is what to do: "kernel.unprivileged_userns_clone=0".
	Do string `json:"do"`
	// Condition is the id of the condition that is gone then.
	Condition string `json:"condition"`
	Flaws     int    `json:"flaws"`
}

// MaxShutBy is the most steps that an entry names.
const MaxShutBy = 10

// SettingChange is a condition that a scan read otherwise than the one before.
type SettingChange struct {
	Condition string `json:"condition"`
	Asks      string `json:"asks"`
	From      string `json:"from,omitempty"`
	To        string `json:"to,omitempty"`
}

// PlainRead takes the marks of code out of a text of a condition, for a place that shows
// plain text.
func PlainRead(s string) string { return strings.ReplaceAll(s, "`", "") }
