package web

import (
	"cmp"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
)

// Form is a form as somebody sent it, together with what is wrong with it. A
// page that shows a form again fills it from here, so nothing that was typed
// is lost, and every problem stands at its field at once (decision U5).
//
// A handler does this:
//
//	form := NewForm(values)                       // or FormOf(r), after a POST
//	form.Name("why", "reason", "the reason")      // the service says "reason", the page calls the field "why"
//	made, err := service.Create(...)
//	if form.Refuse(err) {                         // true for an input that was refused
//	    return s.Render(w, r, http.StatusBadRequest, "exception-new", "Error: ...", page{Form: form})
//	}
type Form struct {
	Values url.Values
	// Refused is set when the input was refused. The partial "refused" then
	// writes the summary.
	Refused bool
	// Lead says what did not happen, "The exception was not made." Without it
	// the summary says that nothing was changed.
	Lead string
	// Lost is set when something was typed that no page sends back: a
	// password, a code, a key. The summary then says so.
	Lost   bool
	errors []core.FieldError
	names  map[string]string // the name of a field in the service, by its id on the page
	labels map[string]string // the words of the summary, by id
	order  []string          // ids
	asked  map[string]bool   // ids whose problem the page has asked for, and so shows
	seen   string            // see Stored
	// Button is set when what was sent is a button and no field: the message about two
	// people then says so.
	Button bool
}

// SummaryLine is one field in the summary: a link to it.
type SummaryLine struct {
	ID, Name string
	Last     bool
}

// NewForm makes a form with the given values. Nil means an empty one.
func NewForm(values url.Values) *Form {
	if values == nil {
		values = url.Values{}
	}
	// What a page showed goes along when a button brings it back without saving.
	return &Form{Values: values, seen: values.Get(seenField), names: map[string]string{}, labels: map[string]string{}, asked: map[string]bool{}}
}

// FormOf reads the form that a request sent.
func FormOf(r *Request) (*Form, error) {
	if err := r.ParseForm(); err != nil {
		return nil, badForm(err)
	}
	return NewForm(r.PostForm), nil
}

func badForm(err error) error {
	if tooLarge := new(http.MaxBytesError); asTooLarge(err, &tooLarge) {
		return err
	}
	return core.Invalidf("", "The form cannot be read. Send it again.")
}

// Name says what a field is called: its id on the page, its name in the
// errors of the service, and the words for it in the summary. The order of
// the calls is the order of the summary.
func (f *Form) Name(id, service, words string) {
	if _, again := f.names[id]; !again {
		f.order = append(f.order, id)
	}
	f.names[id], f.labels[id] = service, words
}

// Get is the value of a field, without space around it.
func (f *Form) Get(name string) string { return strings.TrimSpace(f.Values.Get(name)) }

// Has reports whether a field has a value.
func (f *Form) Has(name string) bool { return f.Get(name) != "" }

// Is reports whether one of the values of a field is the given one, for boxes
// and choices.
func (f *Form) Is(name, value string) bool {
	for _, v := range f.Values[name] {
		if v == value {
			return true
		}
	}
	return false
}

// Set fills a field that has no value yet.
func (f *Form) Set(name, value string) {
	if _, there := f.Values[name]; !there {
		f.Values.Set(name, value)
	}
}

// Forget takes secrets out of a form before it is shown again.
func (f *Form) Forget(names ...string) {
	for _, n := range names {
		f.Lost = f.Lost || f.Values.Get(n) != ""
		delete(f.Values, n)
	}
}

// Date reads a date field. A date that cannot be read is a problem of the
// field. The day begins at 00:00 UTC.
func (f *Form) Date(name string, problems *core.Problems, service string) time.Time {
	s := f.Get(name)
	if s == "" {
		return time.Time{}
	}
	t, err := time.Parse(time.DateOnly, s)
	if err != nil {
		problems.Addf(service, "Give a date as year, month and day, for example 2027-01-31.")
	}
	return t
}

// DateEnd reads a date field that means the end of a day: somebody who sets a
// due date or lets an exception last until a day means that day too.
func (f *Form) DateEnd(name string, problems *core.Problems, service string) time.Time {
	t := f.Date(name, problems, service)
	if t.IsZero() {
		return t
	}
	return core.EndOfDay(t)
}

// Refuse takes the problems out of an error. It reports false for nil and for
// an error that is not about the input: the handler returns that one.
//
// A conflict that names a field is one of the form too: an address or a name
// that is taken.
func (f *Form) Refuse(err error) bool {
	e := core.AsError(err)
	switch {
	case e != nil && e.Code == core.CodeInvalid:
		f.errors = append(f.errors, e.FieldErrors()...)
	case e != nil && e.Code == core.CodeConflict && e.Field != "":
		f.errors = append(f.errors, core.FieldError{Field: e.Field, Message: e.Message})
	default:
		return false
	}
	f.Refused = true
	return true
}

// Summary names the fields with a problem in the order of the page. The page
// may name its fields before or after the refusal.
func (f *Form) Summary() []SummaryLine {
	var out []SummaryLine
	for _, id := range f.order {
		if f.problem(id) != "" {
			out = append(out, SummaryLine{ID: id, Name: f.labels[id]})
		}
	}
	if n := len(out); n > 0 {
		out[n-1].Last = true
	}
	return out
}

// General has the problems that belong to no field of the page. Nothing that
// a service says is lost.
func (f *Form) General() []string {
	var out []string
	for _, x := range f.errors {
		known := false
		for id, name := range f.names {
			known = known || name == x.Field || id == x.Field
		}
		if !known {
			out = append(out, x.Message)
		}
	}
	return out
}

// Unsaid has the problems that no field of the page shows: those of General, and those of a
// field that the handler has named and then not put on the page. Without this, somebody
// reads "The team was not changed." and no reason.
func (f *Form) Unsaid() []string {
	out := f.General()
	for _, id := range f.order {
		if m := f.problem(id); m != "" && !f.asked[id] && !slices.Contains(out, m) {
			out = append(out, m)
		}
	}
	return out
}

// Error is the first problem of a field, "" without one. Who asks for it shows it.
func (f *Form) Error(id string) string {
	f.asked[id] = true
	return f.problem(id)
}

func (f *Form) problem(id string) string {
	name := cmp.Or(f.names[id], id)
	for _, x := range f.errors {
		if x.Field == name || x.Field == id {
			return x.Message
		}
	}
	return ""
}

// Field is a field for the partial "field". Its value and its problem come
// from the form.
func (f *Form) Field(x Field) Field {
	x.ID, x.Name, x.Type = cmp.Or(x.ID, x.Name), cmp.Or(x.Name, x.ID), cmp.Or(x.Type, "text")
	x.Value, x.Error = f.Values.Get(x.Name), f.Error(x.ID)
	if x.Type == "password" || x.Type == "file" {
		f.Lost = f.Lost || x.Value != "" // never sent back
		x.Value = ""
	}
	if x.Type == "area" {
		x.Rows = max(x.Rows, 2)
	}
	for i := range x.Options {
		x.Options[i].Selected = x.Options[i].Value == x.Value
	}
	return x
}

// Field is one field of a form.
type Field struct {
	// ID and Name are the same unless both are set. Type is that of an input,
	// or "area" or "select".
	ID, Name, Label, Type, Value string

	Hint, Error string
	// HintHref and HintLink are a link behind the hint.
	HintHref, HintLink string
	// InputClass is the class of the input itself: mono, code, short, mid2 or
	// auto. Plain switches capital letters and spelling off, for names and codes.
	InputClass      string
	Plain           bool
	Accept          string // the types of a file
	Many            bool   // a list that takes more than one value
	Placeholder     string
	Min, Max        string
	Autocomplete    string
	InputMode       string
	MaxLength, Rows int
	MinLength       int
	Required        bool
	Focus           bool // the field has the focus when the page opens
	Options         []Option
	// Suggest fills the list of an input that takes other text too.
	Suggest []string
}

// HasHint reports whether something stands below the field.
func (x Field) HasHint() bool { return x.Hint != "" || x.HintHref != "" }

// Option is one value of a field with a list.
type Option struct {
	Value, Text string
	Selected    bool
	// Icon and To are for an action of a selection: the icon in front of it, and
	// the address that gets the form when it is not that of the list.
	Icon, To string
}

// Choice is one of several ways to go on, for the partial "choice".
type Choice struct {
	Name, Value, Head, Text string
	On, Many                bool
	// End stands at the end of the line: "38 machines".
	End string
}

// Choice makes one from the form. The first one is on when nothing was
// chosen.
func (f *Form) Choice(name, value, head, text string, first bool) Choice {
	return Choice{Name: name, Value: value, Head: head, Text: text, On: f.Is(name, value) || first && len(f.Values[name]) == 0}
}

// Hidden is a value that a form carries along.
type Hidden struct{ Name, Value string }

// hiddenOf turns a query into hidden fields, in a fixed order.
func hiddenOf(q url.Values, without ...string) []Hidden {
	var out []Hidden
	for _, name := range sortedKeys(q) {
		if !contains(without, name) {
			for _, v := range q[name] {
				out = append(out, Hidden{name, v})
			}
		}
	}
	return out
}
