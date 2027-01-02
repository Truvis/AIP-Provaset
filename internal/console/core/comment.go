package core

import (
	"context"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// ObjectKind is a kind of thing that people comment on or watch.
type ObjectKind string

const (
	OnFinding   ObjectKind = "finding"
	OnTask      ObjectKind = "task"
	OnException ObjectKind = "exception"
	OnMachine   ObjectKind = "machine"
	// OnCVE is a flaw by its id, whether something here has it or not, and
	// OnView a saved filter. They can be watched and have no comments.
	OnCVE  ObjectKind = "cve"
	OnView ObjectKind = "view"
)

// CommentKinds are the things that take comments, WatchKinds those that can be
// watched.
func CommentKinds() []ObjectKind { return []ObjectKind{OnFinding, OnTask, OnException, OnMachine} }
func WatchKinds() []ObjectKind {
	return []ObjectKind{OnFinding, OnTask, OnMachine, OnCVE, OnView}
}

// On names a thing by its kind and its id.
type On struct {
	Kind ObjectKind `json:"kind"`
	ID   string     `json:"id"`
}

// Path is the page of the thing.
func (o On) Path() string {
	switch o.Kind {
	case OnFinding:
		return "/findings/" + o.ID
	case OnTask:
		return "/tasks/" + o.ID
	case OnException:
		return "/exceptions/" + o.ID
	case OnMachine:
		return "/machines/" + o.ID
	case OnCVE:
		return "/cve/" + o.ID
	}
	return ""
}

// pageOf is the page of a thing for somebody who gets a message about it. What is to be fixed has
// one page of its own, so a finding, a task and an exception have that one.
func pageOf(ctx context.Context, r Reader, o On) (string, error) {
	switch o.Kind {
	case OnFinding:
		f, err := r.Finding(ctx, o.ID)
		return vulnPage(f.Fix), err
	case OnTask:
		t, err := r.Task(ctx, o.ID)
		return t.Page(), err
	case OnException:
		x, err := r.Exception(ctx, o.ID)
		if err != nil || x.FindingID == "" {
			return decidedPage, err
		}
		return pageOf(ctx, r, On{OnFinding, x.FindingID})
	}
	return o.Path(), nil
}

// vulnPage is the page of what a fix belongs to, and decidedPage the list of the risks that
// somebody has accepted.
func vulnPage(f Fix) string { return "/vulnerabilities/" + VulnKey(f) }

const decidedPage = "/vulnerabilities?st=accepted&st=false_alarm"

// Page is where the work of a task is done.
func (t Task) Page() string { return vulnPage(t.Fix) }

var flawName = regexp.MustCompile(`^[A-Z][A-Z0-9]{1,15}-[A-Za-z0-9._:-]{1,60}$`)

// check refuses what cannot name a thing before the store is asked.
func (o On) check(kinds []ObjectKind) error {
	if !slices.Contains(kinds, o.Kind) {
		return Invalidf("on", "This is about a %s.", join(kinds))
	}
	if o.Kind == OnCVE {
		if !flawName.MatchString(o.ID) {
			return Invalidf("id", "Name a flaw such as CVE-2024-6387.")
		}
		return nil
	}
	return checkID(o.ID, string(o.Kind))
}

// Comment is a text of a person about a thing. Comments are only added. The
// author can correct one for CommentEdit, and an admin can take the text out.
type Comment struct {
	ID string    `json:"id"`
	On On        `json:"on"`
	At time.Time `json:"at"`
	By Actor     `json:"by"`
	// Text is plain text with line breaks. It is "" when it was removed.
	Text     string    `json:"text"`
	EditedAt time.Time `json:"edited_at,omitzero"`
	// RemovedAt and RemovedBy are the mark that stays.
	RemovedAt time.Time `json:"removed_at,omitzero"`
	RemovedBy Actor     `json:"removed_by,omitzero"`
	// Name is what the thing is called, for lists of comments on many things.
	Name string `json:"name,omitempty"`
	// Note marks the note of a finding, which stands before its comments. It has
	// no id and is changed at the finding. At and By are zero when its history
	// does not say who wrote it.
	Note bool `json:"note,omitempty"`
	// MayEdit and MayRemove are for the one who asks.
	MayEdit   bool `json:"may_edit"`
	MayRemove bool `json:"may_remove"`
	// UserID is the author.
	UserID string `json:"-"`
}

// Limits of comments.
const (
	MaxComment      = 4000
	CommentEdit     = 10 * time.Minute
	maxMentions     = 20
	maxCommentLines = 200
)

func checkComment(text string) (string, error) {
	text = strings.TrimSpace(strings.ReplaceAll(text, "\r\n", "\n"))
	if n := utf8.RuneCountInString(text); n == 0 || n > MaxComment || !utf8.ValidString(text) || strings.ContainsRune(text, 0) || strings.Count(text, "\n") >= maxCommentLines {
		return "", Invalidf("text", "Write a text with 1 to %d characters and at most %d lines.", MaxComment, maxCommentLines)
	}
	return text, nil
}

// mention finds "@name" where no letter, digit or "@" stands before it, so that
// a mail address mentions nobody.
var mention = regexp.MustCompile(`(?:^|[^\pL\pN@._-])@([A-Za-z0-9][A-Za-z0-9._@-]*)`)

// Mentions are the names after "@" in a text, in lower case, each once.
func Mentions(text string) []string {
	var out []string
	for _, m := range mention.FindAllStringSubmatch(text, -1) {
		if name := strings.ToLower(strings.TrimRight(m[1], "._-@")); name != "" && !slices.Contains(out, name) && len(out) < maxMentions {
			out = append(out, name)
		}
	}
	return out
}

// CommentResult is a new or a corrected comment.
type CommentResult struct {
	Comment Comment `json:"comment"`
	// Told are the people and teams that the text mentions, Unknown the names
	// that nobody has.
	Told    []string `json:"told,omitempty"`
	Unknown []string `json:"unknown,omitempty"`
}

// Comments keeps what people write. Reading needs viewer. A contributor writes
// about the tasks, findings and machines of the own teams, an operator about
// everything. No report, no export and no support bundle has a comment.
// internal/console/core implements it.
//
//console:service
type Comments interface {
	// List returns the comments on a thing, the oldest first.
	List(ctx context.Context, p Principal, on On, page Page) (List[Comment], error)
	Add(ctx context.Context, p Principal, on On, text string) (CommentResult, error)
	// Edit corrects a comment of the one who asks, within CommentEdit.
	Edit(ctx context.Context, p Principal, id, text string) (CommentResult, error)
	// Remove takes the text out for good, for example when somebody pasted a
	// password. The mark stays. It needs admin.
	Remove(ctx context.Context, p Principal, id string) error
}

// CommentReader reads comments.
type CommentReader interface {
	Comment(ctx context.Context, id string) (Comment, error)
	Comments(ctx context.Context, on On, page Page) (List[Comment], error)
	// NameOf is what a thing is called: the title of a task, the detection and
	// the machine of a finding. What does not exist is not found.
	NameOf(ctx context.Context, on On) (string, error)
}

// CommentWriter changes comments.
type CommentWriter interface {
	InsertComment(ctx context.Context, c Comment) error
	// UpdateComment stores Text, EditedAt, RemovedAt and RemovedBy.
	UpdateComment(ctx context.Context, c Comment) error
}
