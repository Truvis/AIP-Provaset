package web

import (
	"encoding"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"time"

	"provaset/internal/console/core"
)

// Secret is a form field that is never sent back: a password, a code, a
// private key. It is empty in every page and in every log line. string(s)
// gives the text to the service that needs it.
type Secret string

func (Secret) String() string               { return "" }
func (Secret) GoString() string             { return `""` }
func (Secret) MarshalText() ([]byte, error) { return nil, nil }

// Date is a form field that holds a day, "2026-12-25", or nothing. Days are
// UTC, like every time that the console shows.
type Date string

// Start is the first moment of the day, End the last second. Both are zero
// for an empty field. A target date and the end of an exception mean the end of
// the day that somebody picked.
func (d Date) Start() time.Time { return core.Day(d).Time() }

// End is the last second of the day.
func (d Date) End() time.Time {
	if d == "" {
		return time.Time{}
	}
	return d.Start().Add(24*time.Hour - time.Second)
}

// dateOf is the day of a time as a form field shows it.
func dateOf(t time.Time) Date {
	if t.IsZero() {
		return ""
	}
	return Date(core.DayOf(t))
}

// Upload is a file that came with a form.
type Upload struct {
	Name string `json:"name"`
	Data []byte `json:"-"`
}

// Problems is what is wrong with a form. A page shows all of it at once
// (decision U5): Message at the top, and each entry of Fields next to the
// input of that name.
type Problems struct {
	Message string            `json:"message,omitempty"`
	Fields  map[string]string `json:"fields,omitempty"`
	// RetryAfter is the number of seconds to wait after too many wrong
	// passwords or codes.
	RetryAfter int `json:"retry_after,omitempty"`
}

// Any reports whether there is a problem.
func (p Problems) Any() bool { return p.Message != "" }

// Field is the problem of one input, "" when it has none.
func (p Problems) Field(name string) string { return p.Fields[name] }

// formProblems returns the problems of a form when the error is one that a
// person can solve on the same page.
func formProblems(err error) (Problems, bool) {
	e := core.AsError(err)
	if e == nil {
		return Problems{}, false
	}
	switch e.Code {
	case core.CodeInvalid, core.CodeConflict, core.CodeTooMany, core.CodeNotImplemented, core.CodeUnavailable:
	default:
		return Problems{}, false
	}
	return problemsOf(e), true
}

func problemsOf(e *core.Error) Problems {
	p := Problems{Message: e.Message, RetryAfter: int((e.RetryAfter + time.Second - 1) / time.Second)}
	for _, f := range e.FieldErrors() {
		if f.Field == "" {
			continue
		}
		if p.Fields == nil {
			p.Fields = map[string]string{}
		}
		if p.Fields[f.Field] == "" {
			p.Fields[f.Field] = f.Message
		}
	}
	if e.Field != "" && p.Fields == nil { // a conflict about one field, for example a taken name
		p.Fields = map[string]string{e.Field: e.Message}
	}
	return p
}

// rename moves problems to the inputs that the form has. A service knows the
// field "address" of a webhook, and the form calls it "url". The tag
// `also:"address"` on the field of the form says so.
func (p Problems) rename(form any) {
	if form == nil {
		return
	}
	names, also := map[string]bool{}, map[string][]string{}
	var walk func(t reflect.Type)
	walk = func(t reflect.Type) {
		for i := range t.NumField() {
			f := t.Field(i)
			if f.Anonymous {
				walk(f.Type)
				continue
			}
			names[f.Tag.Get("form")] = true
			if other := f.Tag.Get("also"); other != "" {
				also[other] = append(also[other], f.Tag.Get("form"))
			}
		}
	}
	walk(reflect.TypeOf(form))
	for other, to := range also {
		text := p.Fields[other]
		if text == "" {
			continue
		}
		for _, name := range to {
			if p.Fields[name] == "" {
				p.Fields[name] = text
			}
		}
		if !names[other] {
			delete(p.Fields, other)
		}
	}
}

// again shows the page of a form once more, with everything that was typed and
// every problem. Other errors are for the general handling.
func (s *Server) again(w http.ResponseWriter, r *Request, err error, page, title string, data func(Problems) (any, error)) error {
	problems, ok := formProblems(err)
	if !ok {
		return err
	}
	problems.rename(r.route.Form)
	e := core.AsError(err)
	if e.Err != nil {
		s.log.Warn("a form was refused", "request", r.ID, "route", r.route.name(), "error", e)
	}
	d, err := data(problems)
	if err != nil {
		return err
	}
	if problems.RetryAfter > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(problems.RetryAfter))
	}
	return s.Render(w, r, status(e.Code), page, title, d)
}

// formMemory is more than the largest body that a route allows, so no part of
// a form is ever written to a file: it could be a private key.
const formMemory = 32 << 20

// readForm fills a struct from the body of a form. A field has the tag
// `form:"name"`. The kinds are string, Secret, Date, bool, int, []string,
// []int, *Upload, and a pointer to one of the first five, which stays nil when
// the form does not have the field.
//
// All problems come back as one error, and the struct holds what could be
// read, so that the page can show it again. A field that the struct does not
// know is a problem too: a mistyped name in a template must not be ignored.
//
// into has to be of the type that the route declares: the list of forms in
// docs/CONSOLE_API.md is made from the route table.
func readForm(r *Request, into any) error {
	if declared := r.route.Form; declared != nil && reflect.TypeOf(into).Elem() != reflect.TypeOf(declared) {
		return fmt.Errorf("web: %s declares the form %T and reads %T", r.route.name(), declared, into)
	}
	kind, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil && r.Header.Get("Content-Type") != "" {
		return core.Invalidf("", "The form cannot be read.")
	}
	if kind == "multipart/form-data" {
		err = r.ParseMultipartForm(formMemory)
	} else {
		err = r.ParseForm()
	}
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &tooLarge):
		return err
	case err != nil:
		e := core.Invalidf("", "The form cannot be read.")
		e.Err = err
		return e
	}
	var problems core.Problems
	known := map[string]bool{}
	if err := readFields(r, reflect.ValueOf(into).Elem(), known, &problems); err != nil {
		return err
	}
	for name := range r.PostForm {
		if !known[name] {
			problems.Addf("", "This form has no field %q.", core.Visible(name, 40))
		}
	}
	if r.MultipartForm != nil {
		for name := range r.MultipartForm.File {
			if !known[name] {
				problems.Addf("", "This form takes no file %q.", core.Visible(name, 40))
			}
		}
	}
	return problems.Err()
}

// readFields fills one struct, and those that are embedded in it.
func readFields(r *Request, v reflect.Value, known map[string]bool, problems *core.Problems) error {
	for i := range v.NumField() {
		if v.Type().Field(i).Anonymous {
			if err := readFields(r, v.Field(i), known, problems); err != nil {
				return err
			}
			continue
		}
		name := v.Type().Field(i).Tag.Get("form")
		if name == "" {
			continue
		}
		known[name] = true
		if up, ok := v.Field(i).Addr().Interface().(**Upload); ok {
			file, err := readUpload(r, name)
			if err != nil {
				return err
			}
			*up = file
			continue
		}
		if values, there := r.PostForm[name]; there {
			problems.Add(setField(v.Field(i), name, values))
		}
	}
	return nil
}

func readUpload(r *Request, name string) (*Upload, error) {
	if r.MultipartForm == nil || len(r.MultipartForm.File[name]) == 0 {
		return nil, nil
	}
	h := r.MultipartForm.File[name][0]
	if h.Filename == "" && h.Size == 0 { // a browser sends this when nothing was chosen
		return nil, nil
	}
	f, err := h.Open()
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(f)
	return &Upload{Name: core.Visible(h.Filename, 200), Data: data}, err
}

// setField writes the values of one form field into a field of the struct.
func setField(v reflect.Value, name string, values []string) error {
	if v.Kind() == reflect.Slice {
		out := reflect.MakeSlice(v.Type(), 0, len(values))
		var problem error
		for _, text := range values {
			e := reflect.New(v.Type().Elem()).Elem()
			if err := setField(e, name, []string{text}); err != nil {
				problem = err
				continue
			}
			out = reflect.Append(out, e)
		}
		v.Set(out)
		return problem
	}
	if len(values) != 1 {
		return core.Invalidf(name, "The form has this field more than once.")
	}
	text := values[0]
	if v.Kind() == reflect.Pointer {
		v.Set(reflect.New(v.Type().Elem()))
		v = v.Elem()
	}
	switch v.Kind() {
	case reflect.String:
		v.SetString(text)
		if _, date := v.Interface().(Date); date && text != "" && (len(text) != len(time.DateOnly) || Date(text).Start().IsZero()) {
			return core.Invalidf(name, "Write the day as year, month and day, for example 2026-12-25.")
		}
	case reflect.Bool:
		switch text {
		case "1", "on", "true", "yes":
			v.SetBool(true)
		case "", "0", "off", "false", "no":
			v.SetBool(false)
		default:
			return core.Invalidf(name, "This is a switch: yes or no.")
		}
	case reflect.Int:
		if text = strings.TrimSpace(text); text == "" {
			v.SetInt(0)
			return nil
		}
		n, err := strconv.Atoi(text)
		if err != nil {
			return core.Invalidf(name, "Write a whole number.")
		}
		v.SetInt(int64(n))
	default:
		return errors.New("web: a form struct has a field of a kind that readForm does not know: " + name)
	}
	return nil
}

var _ encoding.TextMarshaler = Secret("")

// words splits what somebody typed into a list: at commas, semicolons and
// line ends.
func words(text string) []string {
	out := []string{}
	for _, w := range strings.FieldsFunc(text, func(c rune) bool { return c == ',' || c == ';' || c == '\n' || c == '\r' }) {
		if w = strings.TrimSpace(w); w != "" {
			out = append(out, w)
		}
	}
	return out
}

// Selection is the part of a form that names rows: single ids, or the query of
// a list, which means every row that matches it ("select all that match" is a
// separate choice). Next is the list to come back to.
type Selection struct {
	IDs []string `form:"ids" also:"findings" json:"ids,omitempty"`
	// All is true when Filter counts and not the ids. An empty filter then
	// means every row.
	All    bool   `form:"all" json:"all"`
	Filter string `form:"filter" json:"filter,omitempty"`
	Next   string `form:"next" json:"next,omitempty"`
}

func (s Selection) query() (url.Values, error) {
	q, err := url.ParseQuery(strings.TrimPrefix(s.Filter, "?"))
	if err != nil {
		return nil, core.Invalidf("filter", "The filter cannot be read.")
	}
	return q, nil
}

func (s Selection) findings() (core.FindingSelection, error) {
	if !s.All {
		sel := core.FindingSelection{IDs: s.IDs}
		return sel, sel.Check()
	}
	q, err := s.query()
	if err != nil {
		return core.FindingSelection{}, err
	}
	f, err := core.ParseFindingFilter(q, core.PageParameters()...)
	return core.FindingSelection{Filter: &f}, err
}

func (s Selection) machines() (core.MachineSelection, error) {
	if !s.All {
		sel := core.MachineSelection{IDs: s.IDs}
		return sel, sel.Check()
	}
	q, err := s.query()
	if err != nil {
		return core.MachineSelection{}, err
	}
	f, err := core.ParseMachineFilter(q, core.PageParameters()...)
	return core.MachineSelection{Filter: &f}, err
}
