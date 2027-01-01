package core

import (
	"context"
	"time"
)

// InboxKind says why something is on the page "For me".
type InboxKind string

const (
	InboxAssigned  InboxKind = "assigned"  // a task was given to you or to your team
	InboxMentioned InboxKind = "mentioned" // a comment names you or your team
	InboxComment   InboxKind = "comment"   // a comment on what you watch
	InboxNotFixed  InboxKind = "not_fixed" // a scan still found what was reported as done
	InboxDone      InboxKind = "done"      // a scan has proven a task
	InboxEnded     InboxKind = "ended"     // nothing of a task is left, and no scan has proven it
	InboxChanged   InboxKind = "changed"   // a scan changed what you watch
	InboxAsked     InboxKind = "asked"     // somebody asks for a date or an owner
	InboxAnswered  InboxKind = "answered"  // somebody answered you
	InboxCancelled InboxKind = "cancelled" // a task that you watch was cancelled
	InboxAttacks   InboxKind = "attacks"   // what is known about attacks on a flaw that you watch is different
)

// InboxKinds returns every kind.
func InboxKinds() []InboxKind {
	return []InboxKind{InboxAssigned, InboxMentioned, InboxComment, InboxNotFixed, InboxDone, InboxEnded, InboxChanged, InboxAsked, InboxAnswered, InboxCancelled, InboxAttacks}
}

// InboxItem is one thing that a person should know.
type InboxItem struct {
	ID   string    `json:"id"`
	At   time.Time `json:"at"`
	Kind InboxKind `json:"kind"`
	On   On        `json:"on"`
	// Name is what the thing is called now, N a number that belongs to the
	// kind: machines of InboxNotFixed, findings of InboxChanged.
	Name string `json:"name"`
	N    int    `json:"n,omitempty"`
	By   Actor  `json:"by,omitzero"`
	// Text is the comment or the question. It is read where it is kept, so a
	// text that was removed is gone here too.
	Text   string `json:"text,omitempty"`
	ScanID string `json:"scan_id,omitempty"`
	Read   bool   `json:"read"`

	// UserID, CommentID, RequestID and Once are for the store. Items of one
	// user with the same Once become one, and their numbers are added up.
	UserID    string `json:"-"`
	CommentID string `json:"-"`
	RequestID string `json:"-"`
	Once      string `json:"-"`
}

// ForMe is the page of a person.
type ForMe struct {
	// Tasks are the open tasks of the person, Team those of the own teams that
	// nobody in them has taken, both by urgency.
	Tasks []Task `json:"tasks"`
	Team  []Task `json:"team"`
	// Asked are the open questions to the own teams.
	Asked []Request `json:"asked"`
	// Items are the latest news, the last one first.
	Items List[InboxItem] `json:"items"`
	Count ForMeCount      `json:"count"`
}

// ForMeCount is the number in the header.
type ForMeCount struct {
	Unread int `json:"unread"`
	// Tasks are the open tasks that are given to the person.
	Tasks int `json:"tasks"`
}

// Watch is something that a person wants to hear about.
type Watch struct {
	On    On        `json:"on"`
	Name  string    `json:"name"`
	Since time.Time `json:"since"`
	// Auto is true when the console began it because the person worked on it.
	Auto bool `json:"auto"`
}

// Limits of what one person has.
const (
	MaxWatches = 500
	// InboxDays is how long an item stays that was read.
	InboxDays = 90
)

// Inbox is what one person sees on "For me". It needs viewer and is always
// about the one who asks. internal/console/core implements it.
//
//console:service
type Inbox interface {
	ForMe(ctx context.Context, p Principal, page Page) (ForMe, error)
	// Count is asked for by every page.
	Count(ctx context.Context, p Principal) (ForMeCount, error)
	// Read marks items as read and returns their number. No ids means all.
	Read(ctx context.Context, p Principal, ids []string) (int, error)
	Watches(ctx context.Context, p Principal) ([]Watch, error)
	// Watch begins or ends watching a thing.
	Watch(ctx context.Context, p Principal, on On, yes bool) error
	Watching(ctx context.Context, p Principal, on On) (bool, error)
	// WatchedBy names everybody who watches a thing, by name: they are told when
	// something changes about it.
	WatchedBy(ctx context.Context, p Principal, on On) ([]PersonRef, error)
}

// InboxReader reads it.
type InboxReader interface {
	InboxItems(ctx context.Context, userID string, page Page) (List[InboxItem], error)
	CountUnread(ctx context.Context, userID string) (int, error)
	// CountTasksOf counts the tasks that are given to a user and have something
	// left. Every page asks for it.
	CountTasksOf(ctx context.Context, userID string) (int, error)
	WatchesOf(ctx context.Context, userID string) ([]Watch, error)
	Watching(ctx context.Context, userID string, on On) (bool, error)
	// Watchers are the ids of the users who watch a thing.
	Watchers(ctx context.Context, on On) ([]string, error)
	// WatchedFlaws and WatchedFindings leave those of a list that somebody
	// watches.
	WatchedFlaws(ctx context.Context, ids []string) ([]string, error)
	WatchedFindings(ctx context.Context, ids []string) ([]string, error)
	// WatchedViews are the saved filters that somebody watches, with the number
	// of their matches at the last look.
	WatchedViews(ctx context.Context) ([]WatchedView, error)
}

// WatchedView is a saved filter that somebody watches.
type WatchedView struct {
	Filter SavedFilter
	UserID string
	Last   int
}

// InboxWriter changes it.
type InboxWriter interface {
	AddInbox(ctx context.Context, items []InboxItem) error
	// ReadInbox marks items of a user as read. No ids means all.
	ReadInbox(ctx context.Context, userID string, ids []string, at time.Time) (int, error)
	// PurgeInbox deletes read items from before then.
	PurgeInbox(ctx context.Context, before time.Time) (int, error)
	SaveWatch(ctx context.Context, userID string, w Watch) error
	DeleteWatch(ctx context.Context, userID string, on On) error
	// SetWatchedView stores the number of matches.
	SetWatchedView(ctx context.Context, userID, filterID string, n int) error
}

// RequestKind is a question from one person to others.
type RequestKind string

const (
	// RequestDate asks a team until when something will be repaired.
	RequestDate RequestKind = "date"
	// RequestOwner asks the operators to name an owner for machines without
	// one.
	RequestOwner RequestKind = "owner"
	// RequestAccept asks the operators whether the risk of a vulnerability can be accepted:
	// Vulnerabilities.AskToAccept.
	RequestAccept RequestKind = "accept"
)

// Request is a question that waits for an answer. It changes no finding.
type Request struct {
	ID   string      `json:"id"`
	Kind RequestKind `json:"kind"`
	// Team is who should answer. Without one the operators are asked, for
	// example because an owner is no team.
	Team  *TeamRef `json:"team,omitempty"`
	Owner string   `json:"owner,omitempty"`
	// TaskID or FixKey say what it is about. Neither means everything that is
	// late or exposed there.
	TaskID string `json:"task_id,omitempty"`
	FixKey string `json:"fix,omitempty"`
	About  string `json:"about,omitempty"` // the title of the task or the package
	Text   string `json:"text,omitempty"`
	// Until is the end that somebody wants for an accepted risk.
	Until time.Time `json:"until,omitzero"`
	By    Actor     `json:"by"`
	At    time.Time `json:"at"`

	AnsweredAt time.Time `json:"answered_at,omitzero"`
	AnsweredBy Actor     `json:"answered_by,omitzero"`
	// Date is the day that was named, Answer a text.
	Date   time.Time `json:"date,omitzero"`
	Answer string    `json:"answer,omitempty"`

	UserID string `json:"-"` // who asked
}

// NewRequest is the form of a question. A date is asked of one of TaskID, Owner
// or TeamID.
type NewRequest struct {
	Kind   RequestKind `json:"kind"`
	TeamID string      `json:"team_id,omitempty"`
	Owner  string      `json:"owner,omitempty"`
	TaskID string      `json:"task_id,omitempty"`
	FixKey string      `json:"fix,omitempty"`
	Text   string      `json:"text,omitempty"`
}

// RequestAnswer is the answer. One of Date and Text is needed.
type RequestAnswer struct {
	Date time.Time
	Text string
}

// OwnerNamed is what NameOwner has done.
type OwnerNamed struct {
	Machines int    `json:"machines"`
	Owner    string `json:"owner"`
}

// RequestAgain is how long one person waits before the same question can be
// asked again while it has no answer.
const RequestAgain = 24 * time.Hour

// Requests are "ask for a date" and "name an owner". internal/console/core
// implements it.
//
//console:service
type Requests interface {
	// Ask needs viewer: a manager who reads the console has to be able to ask.
	// It changes nothing but the question itself, one person can ask the same
	// thing once in RequestAgain, and it is in the audit log.
	Ask(ctx context.Context, p Principal, in NewRequest) (Request, error)
	// List has the open questions, and those answered in the last 30 days when
	// answered is true. The last one comes first.
	List(ctx context.Context, p Principal, answered bool) ([]Request, error)
	// Answer needs contributor in the team that was asked, or operator. A date
	// for a task becomes the date of the task when the policy allows it.
	Answer(ctx context.Context, p Principal, id string, in RequestAnswer) (Request, error)
	// NameOwner gives machines without an owner to a team or to an owner by
	// name, and answers the open questions about them. It needs operator.
	NameOwner(ctx context.Context, p Principal, sel MachineSelection, owner string) (OwnerNamed, error)
	// AskAboutAccess sends each owner the list of the machines that the console
	// cannot read, or reads less well than before, with the question until when
	// that is repaired. It needs operator. Who was asked in RequestAgain is not
	// asked again.
	AskAboutAccess(ctx context.Context, p Principal) (AccessAsked, error)
}

// AccessAsked is what AskAboutAccess has done.
type AccessAsked struct {
	// Owners were asked about Machines. Before were asked already.
	Owners   int `json:"owners"`
	Machines int `json:"machines"`
	Before   int `json:"asked_before"`
	// WithoutOwner machines have nobody who could be asked.
	WithoutOwner int `json:"without_owner"`
}

// RequestReader reads questions.
type RequestReader interface {
	Request(ctx context.Context, id string) (Request, error)
	// Requests lists the open ones, and those answered since then unless it is
	// zero. The last one comes first, at most 200.
	Requests(ctx context.Context, answeredSince time.Time) ([]Request, error)
}

// RequestWriter changes them.
type RequestWriter interface {
	InsertRequest(ctx context.Context, r Request) error
	// UpdateRequest stores the answer.
	UpdateRequest(ctx context.Context, r Request) error
}
