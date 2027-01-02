package web

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"slices"
	"strings"

	"provaset/internal/console/core"
)

// Two people can have the same page open. The form of the second one sends every field,
// also those that the first one has changed meanwhile, and would silently take that back.
// So a form carries a digest of each value that it was made with. What its reader has not
// touched keeps the value that is stored now, and what both have changed is asked again.

// seenField is the hidden field with the digests.
const seenField = "seen"

// A Shared is a field of a form about something that several people can change.
type Shared struct {
	Key   string
	ID    string // of the field on the page, when it is not Key
	Words string // "the owner"
	// Box is true for boxes to tick: a form does not send one that is empty.
	Box bool
	// Only is true for something that nobody types, such as the version of the rules.
	// When it differs, the page is too old as a whole.
	Only bool
	// Now is what is stored, in words, for a value that is no text of a person: "In
	// progress" for in_progress. "" shows the value.
	Now string
}

func digestOf(list []string) string {
	clean := make([]string, 0, len(list))
	for _, v := range list {
		if v = strings.TrimSpace(strings.ReplaceAll(v, "\r\n", "\n")); v != "" {
			clean = append(clean, v)
		}
	}
	slices.Sort(clean)
	sum := sha256.Sum256([]byte(strings.Join(clean, "\x00")))
	return hex.EncodeToString(sum[:8])
}

// wholeOf is something that a form shows in so many fields that the change of another
// person cannot be put into them, such as the parts of a report. Then the form asks as a
// whole.
func wholeOf(parts ...any) url.Values {
	data, err := json.Marshal(parts)
	if err != nil { // no part has a value that JSON does not know
		panic(err)
	}
	return url.Values{"all": {string(data)}}
}

// wholeShared is the one field of a form about something whole: "this template".
func wholeShared(words string) []Shared {
	return []Shared{{Key: "all", Words: words, Only: true}}
}

// Stored says which values are stored when the form is shown, for the next Rebase.
func (f *Form) Stored(stored url.Values, fields []Shared) *Form {
	seen := url.Values{}
	for _, x := range fields {
		seen.Set(x.Key, digestOf(stored[x.Key]))
	}
	f.seen = seen.Encode()
	return f
}

// Seen is the value of the hidden field "seen", "" for a form about nothing that is stored.
func (f *Form) Seen() string { return f.seen }

// Rebase puts the values that are stored now into the fields that the reader of the form
// has left as they were. It reports false, with the problems in the form, when somebody
// else has changed a field since the page was made that the reader changes too. Sending
// the form again then is meant. words has what is stored in words, for a value that is no
// text of a person: "In progress" for the state in_progress.
func (f *Form) Rebase(stored url.Values, fields []Shared, words ...map[string]string) bool {
	before, err := url.ParseQuery(f.Values.Get(seenField))
	delete(f.Values, seenField)
	f.Stored(stored, fields)
	if err != nil || len(before) == 0 {
		return true // the page does not say what it showed
	}
	good := true
	for _, x := range fields {
		was, now := before.Get(x.Key), digestOf(stored[x.Key])
		mine, sent := f.Values[x.Key]
		switch {
		case !before.Has(x.Key) || was == now || !sent && !x.Box && !x.Only:
		case x.Only:
			good = false
			f.errors = append(f.errors, core.FieldError{Field: x.Key, Message: "Somebody else has changed " + x.Words + " since this page was opened. Open this page once more beside this one to see what is stored now, and save again here when you mean it."})
		case digestOf(mine) == was:
			f.Values[x.Key] = stored[x.Key]
		case digestOf(mine) != now:
			good = false
			said := x.Now
			for _, w := range words {
				said = cmp.Or(said, w[x.Key])
			}
			is := core.Visible(cmp.Or(said, strings.Join(stored[x.Key], ", ")), 100)
			if is != "" {
				is = ", to \"" + is + "\""
			} else {
				is = ". It is empty now"
			}
			again := "Save again to put yours in its place."
			if f.Button {
				again = "Look at it, and do it again when you mean it."
			}
			f.errors = append(f.errors, core.FieldError{Field: cmp.Or(x.ID, x.Key), Message: "Somebody else has changed " + x.Words + " since this page was opened" + is + ". " + again})
		}
	}
	f.Refused = f.Refused || !good
	return good
}

// yesNo is what a box says about a field that asks "whether".
func yesNo(yes bool) string { return map[bool]string{true: "yes", false: "no"}[yes] }
