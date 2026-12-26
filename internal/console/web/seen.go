package web

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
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
// the form again then is meant.
func (f *Form) Rebase(stored url.Values, fields []Shared) bool {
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
			f.errors = append(f.errors, core.FieldError{Field: x.Key, Message: "Somebody else has changed " + x.Words + " since this page was opened. Look at what is stored now, and save again when you mean it."})
		case digestOf(mine) == was:
			f.Values[x.Key] = stored[x.Key]
		case digestOf(mine) != now:
			good = false
			is := core.Visible(strings.Join(stored[x.Key], ", "), 100)
			f.errors = append(f.errors, core.FieldError{Field: cmp.Or(x.ID, x.Key), Message: "Somebody else has changed " + x.Words + " since this page was opened, to \"" + is + "\". Save again to put yours in its place."})
		}
	}
	f.Refused = f.Refused || !good
	return good
}
