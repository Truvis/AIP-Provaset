package core

import (
	"strings"
	"time"
	"unicode/utf8"
)

// WorkState is how far people are with a finding. It never closes a finding,
// only a scan does.
type WorkState string

const (
	WorkNone       WorkState = "none"
	WorkInProgress WorkState = "in_progress"
	// WorkReportedFixed waits for the next scan. When that scan still finds
	// the flaw, the state goes back to in progress.
	WorkReportedFixed WorkState = "reported_fixed"
)

// WorkStates returns every state in the order a page lists them.
func WorkStates() []WorkState { return []WorkState{WorkNone, WorkInProgress, WorkReportedFixed} }

// Limits of the text that people add.
const (
	MaxOwner     = 100
	MaxTicketURL = 500
)

// DueByPerson is the Finding.DueRule of a date that somebody set. No target
// policy changes such a date.
const DueByPerson = "person"

// Work is what people add to a finding.
type Work struct {
	State WorkState `json:"state"`
	// Owner is a team or a person, free text. "" means the owner of the
	// machine.
	Owner string `json:"owner,omitempty"`
	Note  string `json:"note,omitempty"`
	// TicketURL is an https link into another system.
	TicketURL string `json:"ticket_url,omitempty"`
	// DueAt is a target date that a person set. Zero means the one of the
	// target policy.
	DueAt time.Time `json:"due_at,omitzero"`
	// StateAt is when State was set.
	StateAt time.Time `json:"state_at,omitzero"`
}

// WorkChange is an edit of one or many findings. A nil field stays as it is.
type WorkChange struct {
	State *WorkState
	Owner *string
	Note  *string
	// AddNote adds a line to the note that is there. It is for many findings
	// at once, and not together with Note.
	AddNote   *string
	TicketURL *string
	// DueAt sets a date of its own. The zero time goes back to the date of
	// the target policy.
	DueAt *time.Time
	// ByTask is set when a task writes to its findings. The history has
	// ReasonTask then.
	ByTask bool
}

// Empty reports whether the change does nothing.
func (c WorkChange) Empty() bool {
	return c.State == nil && c.Owner == nil && c.Note == nil && c.AddNote == nil && c.TicketURL == nil && c.DueAt == nil
}

// Check reports the first problem of the input and trims the text.
func (c *WorkChange) Check() error {
	if c.Empty() {
		return Invalidf("", "Nothing was chosen to change.")
	}
	var p Problems
	if c.State != nil && !(*c.State == WorkNone || *c.State == WorkInProgress || *c.State == WorkReportedFixed) {
		p.Addf("work", "The work state is none, in_progress or reported_fixed.")
	}
	p.Add(checkOwner(c.Owner))
	if c.Note != nil && utf8.RuneCountInString(*c.Note) > MaxNotes {
		p.Addf("note", "A note has at most %d characters.", MaxNotes)
	}
	if c.AddNote != nil {
		*c.AddNote = strings.TrimSpace(*c.AddNote)
		switch {
		case c.Note != nil:
			p.Addf("note", "Set the note or add to it, not both.")
		case *c.AddNote == "" || utf8.RuneCountInString(*c.AddNote) > MaxNotes:
			p.Addf("note", "Write a note with at most %d characters.", MaxNotes)
		}
	}
	if c.TicketURL != nil && *c.TicketURL != "" {
		link, ok := SafeLink(strings.TrimSpace(*c.TicketURL))
		if !ok || len(link) > MaxTicketURL {
			p.Addf("ticket_url", "A ticket link starts with https:// and has at most %d characters.", MaxTicketURL)
		} else {
			c.TicketURL = &link
		}
	}
	return p.Err()
}

// checkOwner trims an owner and checks its length and characters.
func checkOwner(owner *string) error {
	if owner == nil {
		return nil
	}
	*owner = strings.TrimSpace(*owner)
	if utf8.RuneCountInString(*owner) > MaxOwner || Visible(*owner, 0) != *owner {
		return Invalidf("owner", "An owner is one line of at most %d visible characters.", MaxOwner)
	}
	return nil
}

// Apply changes a finding and reports whether anything is different. machine
// and policy give the date back that a removed date of a person had replaced.
func (c WorkChange) Apply(f *Finding, m Machine, policy *TargetPolicy, at time.Time) bool {
	before := f.Work
	if c.State != nil && *c.State != f.Work.State {
		f.Work.State, f.Work.StateAt = *c.State, at
	}
	if c.Owner != nil {
		f.Work.Owner = *c.Owner
	}
	if c.Note != nil {
		f.Work.Note = *c.Note
	}
	if c.AddNote != nil {
		// The new line comes first, so that a cut at the limit loses the oldest.
		note := []rune(strings.TrimSpace(*c.AddNote + "\n" + f.Work.Note))
		f.Work.Note = string(note[:min(len(note), MaxNotes)])
	}
	if c.TicketURL != nil {
		f.Work.TicketURL = *c.TicketURL
	}
	if c.DueAt != nil && !c.DueAt.Equal(f.Work.DueAt) {
		f.Work.DueAt = *c.DueAt
		f.DueAt, f.DueRule, f.DueDays = *c.DueAt, DueByPerson, 0
		if c.DueAt.IsZero() {
			f.DueRule = ""
			// The clock of the policy did not stop meanwhile.
			policy.SetDue(f, m, f.OpenedAt)
		}
	}
	return f.Work != before
}

// MaxSelection is the most ids that one call can name. A filter can select
// more.
const MaxSelection = 1000

// FindingSelection names the findings of a bulk action: ids that were ticked,
// or everything that matches a filter. "Select all N that match" is the
// second one, and it is a choice of its own.
type FindingSelection struct {
	IDs    []string
	Filter *FindingFilter
}

// Check reports a selection that names nothing, both or too much.
func (s FindingSelection) Check() error { return checkSelection(len(s.IDs), s.Filter != nil) }

// MachineSelection is the same for machines.
type MachineSelection struct {
	IDs    []string
	Filter *MachineFilter
}

// Check reports a selection that names nothing, both or too much.
func (s MachineSelection) Check() error { return checkSelection(len(s.IDs), s.Filter != nil) }

func checkSelection(ids int, filter bool) error {
	switch {
	case ids == 0 && !filter:
		return Invalidf("ids", "Nothing is selected.")
	case ids > 0 && filter:
		return Invalidf("ids", "Select single rows or everything that matches, not both.")
	case ids > MaxSelection:
		return Invalidf("ids", "At most %d rows can be named in one call.", MaxSelection)
	}
	return nil
}

// SelectionPreview is the page between a selection and its effect.
type SelectionPreview struct {
	// Findings is the exact number. Open ones can be worked on, the rest is
	// left alone.
	Findings int `json:"findings"`
	Open     int `json:"open"`
	Machines int `json:"machines"`
	// Detections is how many different ones the findings have. An exception
	// takes findings of one detection only.
	Detections int `json:"detections"`
	// Accepted are covered by an exception already.
	Accepted int `json:"accepted"`
	KEV      int `json:"kev"`
	// Overdue are open and past their target date. Owned have an owner now.
	Overdue int `json:"overdue"`
	Owned   int `json:"owned"`
}
