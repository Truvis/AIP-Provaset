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

// Rank is higher for the more urgent answer.
func (a Answer) Rank() int { return len(Answers()) - slices.Index(Answers(), a.Or()) }

// Word is the answer as a person reads it.
func (a Answer) Word() string {
	return map[Answer]string{AnswerYes: "Yes", AnswerNotChecked: "Not checked", AnswerOnlyIf: "Only if", AnswerProtected: "Protected", AnswerNotInUse: "Not in use"}[a.Or()]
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
	// Checked is true when somebody has checked what its reader wrote. It stays in the scan: a
	// flaw with one reader alone is never shut out, so no step can be said to do so.
	Checked bool `json:"-"`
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
	// Flaws is how many findings of this machine take it.
	Flaws int `json:"flaws"`
}

// Setting reports whether the condition was read and can change on the machine, so that the
// history can say from what to what.
func (c ConditionRead) Setting() bool {
	return (c.State == ConditionThere || c.State == ConditionNotThere) && !slices.Contains([]string{ShapeInUse, ShapeCheck, ShapeNotSorted, ShapePerson}, c.Shape)
}

// ChangedFrom reports whether somebody has changed it between two scans. Of a setting every
// other value counts. Of the rest only that it has come or gone: whether a part of the kernel is
// loaded or can be loaded by an account changes from hour to hour and says nothing new.
func (c ConditionRead) ChangedFrom(old ConditionRead) bool {
	if c.Shape != old.Shape || !c.Setting() || !old.Setting() {
		return false
	}
	return c.State != old.State || strings.HasSuffix(c.Shape, "-setting") && c.Read != old.Read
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

// Add counts one flaw. Nil is one of which nobody knows anything.
func (c *AnswerCounts) Add(a *Applies) { *c.field(a.AnswerOf())++ }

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
