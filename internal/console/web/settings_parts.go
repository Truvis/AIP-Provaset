package web

import (
	"cmp"
	"context"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
)

// What several pages of the settings need, beside templates/parts/settings.html.

// setHead is the title of a page of the settings. With List it stands beside the list of all
// pages on /settings, which has the first title.
type setHead struct {
	List bool
	Text string
}

func newSetHead(v View, text string) setHead {
	return setHead{v.Frame != nil && v.Frame.List, text}
}

// sure is a step that cannot be taken back, with the words that ask once more. Form is the id
// of the form that it sends, "" for the one around it. A step in the middle of a form needs a
// form of its own: the Enter key presses the first button of a form.
type sure struct{ Button, Text, Does, Action, Form string }

func newSure(button, text, does, action string, form ...string) sure {
	return sure{button, text, does, action, strings.Join(form, "")}
}

// everyPage reads a list to its end, at most so many rows. It is for lists
// that are short by their nature: users, tokens, templates, destinations.
func everyPage[T any](ctx context.Context, most int, f func(core.Page) (core.List[T], error)) ([]T, error) {
	var out []T
	page := core.Page{Limit: core.MaxPageSize}
	for {
		list, err := f(page)
		if err != nil {
			return nil, err
		}
		out = append(out, list.Items...)
		if page.Cursor = list.Next; list.Next == "" || len(out) >= most || ctx.Err() != nil {
			return out, ctx.Err()
		}
	}
}

// shortList is the most rows of a list that a page reads as a whole.
const shortList = 1000

// place writes where something stands in its list, and who its neighbours
// are.
func (b *Bar) place(ids []string, id, path string) {
	i := slices.Index(ids, id)
	if i < 0 {
		return
	}
	b.Position = num(i+1) + " of " + num(len(ids))
	if i > 0 {
		b.Previous = path + ids[i-1]
	}
	if i+1 < len(ids) {
		b.Next = path + ids[i+1]
	}
}

// andMore writes names in a sentence: "A, B and 3 more".
func andMore(names []string, most int) string {
	if len(names) > most {
		return strings.Join(names[:most], ", ") + " and " + num(len(names)-most) + " more"
	}
	if n := len(names); n > 1 {
		return strings.Join(names[:n-1], ", ") + " and " + names[n-1]
	}
	return strings.Join(names, "")
}

// taken turns a conflict into a problem of the field that has the conflict: a
// name that somebody else has.
func taken(err error, field string) error {
	if e := core.AsError(err); e != nil && e.Code == core.CodeConflict {
		return core.Invalidf(cmp.Or(e.Field, field), "%s", e.Message)
	}
	return err
}

// clock is a time in a sentence: "today at 07:55 UTC".
func clock(now, t time.Time) string {
	if days(now, t) == 0 {
		return "today at " + t.UTC().Format("15:04") + " UTC"
	}
	return longDay(t) + " at " + t.UTC().Format("15:04") + " UTC"
}
