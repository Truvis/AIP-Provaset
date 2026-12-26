package web

import (
	"errors"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"provaset/internal/console/core"
)

// The types in this file are what the partials in templates/partials take.
// The comment above each partial names its type.

func sortedKeys[V any](m map[string]V) []string { return slices.Sorted(maps.Keys(m)) }

func contains(list []string, s string) bool { return slices.Contains(list, s) }

func asTooLarge(err error, e **http.MaxBytesError) bool { return errors.As(err, e) }

// Button is a link that looks like a button.
type Button struct {
	Href, Text, Icon string
	Main, Small      bool
}

// Empty is what stands in the place of an empty list: why it is empty, and
// what to do next.
type Empty struct {
	Head, Text string
	Actions    []Button
	Icon       string
}

// Pair is a name with a value.
type Pair struct {
	Name, Text, Sub string
	Href            string
	// Away is set for a link to another host, Late for ochre, None for a value
	// that is not there.
	Away, Late, None bool
	// SubHref makes a link of Sub.
	SubHref string
	// Mono is set for a value that was read from a machine or stands in a
	// command.
	Mono bool
}

// Working is work that goes on. The page asks for it again while Running.
type Working struct {
	ID, Lead, Text string
	Href, Link     string
	Running        bool
}

// Segments is a choice of one of a few views.
type Segments struct {
	// Text stands before the choices, Label is for a reader.
	Text, Label string
	Small       bool
	Items       []Segment
}

// Segment is one of them.
type Segment struct {
	Text, Href string
	Current    bool
	Icon       string
}

// Export is the menu with the files of a list.
type Export struct {
	What  string
	Links []Segment
}

// Columns is the menu that chooses the columns of a list.
type Columns struct {
	Action  string
	Keep    []Hidden
	Choices []Option
}

// Column is one column of a list.
type Column struct {
	Text string
	// Cell is the class of the head: "r" for numbers, "lo" for a column that a
	// narrow window leaves out.
	Cell string
	Pick bool
	// Sort is the address that sorts by it, Sorted "ascending" or
	// "descending" when the list is sorted by it.
	Sort, Sorted string
}

// Bulk is the bar with the actions for a selection.
type Bulk struct {
	// Many is the noun: "machines". One follows from it.
	Many string
	// All is the address of "select all that match the filter".
	All, AllText string
	Actions      []Option
	// More are actions that are needed less often. They stand in a menu.
	More []Option
}

// One is the noun for a single thing.
func (b Bulk) One() string { return strings.TrimSuffix(b.Many, "s") }

// Pager says where a page of a list is. Of is the length of the list with its
// noun, "" when nobody counted it.
type Pager struct {
	From, To    int
	Of          string
	First, Next string
}

// newPager makes the pager of a list of n rows on this page. The number of the
// first row travels in "from": it is for people and decides nothing.
func newPager(r *Request, n int, next, of string) Pager {
	q := r.URL.Query()
	from := 1
	if q.Get("cursor") != "" {
		from = number(q.Get("from"), 1, 1<<30)
	}
	p := Pager{From: from, To: from + n - 1, Of: of}
	if n == 0 {
		p.From, p.To = 0, 0
	}
	if next != "" {
		p.Next = r.URL.Path + "?" + with(q, "cursor", next, "from", itoa(from+n)).Encode()
	}
	if q.Get("cursor") != "" {
		p.First = address(r.URL.Path, with(q, "cursor", "", "from", ""))
	}
	return p
}

// number reads a number between bounds. Anything else is the lower one.
func number(s string, low, high int) int {
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' || n > high {
			return low
		}
		n = n*10 + int(c-'0')
	}
	return min(max(n, low), high)
}

// with returns a copy of a query with other values. An empty value takes a
// name out.
func with(q url.Values, pairs ...string) url.Values {
	out := maps.Clone(q)
	if out == nil {
		out = url.Values{}
	}
	for i := 0; i+1 < len(pairs); i += 2 {
		if pairs[i+1] == "" {
			delete(out, pairs[i])
		} else {
			out[pairs[i]] = []string{pairs[i+1]}
		}
	}
	return out
}

// address is a path with a query, without a lone question mark.
func address(path string, q url.Values) string {
	if len(q) == 0 {
		return path
	}
	return path + "?" + q.Encode()
}

// Tick is one machine in a picture. Class is a letter of the design: x exposed,
// v by version, u other open findings, s not exposed, o nothing open, n not
// checked, i being checked, t waiting. xa, va and nx are those that attackers
// use, and one that was exposed before. Title is "name|what it says".
type Tick struct{ Class, Title string }

// Bar is the way back from a detail page, with its place in the list.
type Bar struct {
	Back, BackText string
	// Here is the name of the page itself, for a page whose title is another one.
	Here           string
	Position       string
	Previous, Next string
	// What the list has: "finding".
	What string
}

// SavedLink is a saved filter with the number of its matches.
type SavedLink struct {
	Name, Href string
	N          int
	More       bool
	// Made is set for one that a person made, and not for one that everybody
	// has.
	Made bool
}

// savedLinks turns saved filters into links to their lists.
func savedLinks(list []core.FilterCount) []SavedLink {
	var out []SavedLink
	for _, f := range list {
		path := "/findings"
		if q, err := url.ParseQuery(f.Filter.Query); err == nil && onlyClosed(q) {
			path = "/findings/closed"
		}
		switch f.Filter.Page {
		case core.FilterFixes:
			path = "/fixes"
		case core.FilterMachines:
			path = "/machines"
		}
		out = append(out, SavedLink{Name: f.Filter.Name, Href: path + "?" + f.Filter.Query, N: f.Total.N, More: f.Total.More, Made: f.Filter.ID != ""})
	}
	return out
}

// onlyClosed reports whether a filter of findings asks for closed ones alone.
func onlyClosed(q url.Values) bool {
	states := q["state"]
	return len(states) > 0 && !slices.ContainsFunc(states, func(s string) bool { return s != string(core.FindingResolved) && s != string(core.FindingRetired) })
}

// FilterForm is the form above a list.
type FilterForm struct {
	Action, Text, Hint string
	// WiderText is the name of the fields that are folded away, "More filters"
	// without one.
	WiderText string
	// Keep are values of the page that the form must not lose, such as the
	// grouping.
	Keep   []Hidden
	Fields []Field
	// Wider are the fields that are folded away. The tokens say which are set, so
	// the menu stays closed: open it would lie over the list.
	Wider  []Field
	Tokens []Token
	// Clear is the address without a filter, Save the page that saves it.
	Clear, Save string
	// Label is what the field for text is called, "Text" without one. Says is
	// the name of the form for a reader, "Filter the list" without one.
	Label, Says string
}

// Token is a filter that is set. Its address leaves it out.
type Token struct{ Text, Href string }

// clean reports the address of a filter form that was sent. A browser sends
// every field, also the empty ones, and an address that somebody passes on
// should say only what is set. ok is false for any other request.
//
// A field with a name that begins with "is." is a short form for people:
// translate turns it into names of the filter.
func clean(r *Request, translate map[string]func(q url.Values, value string)) (to string, ok bool) {
	q := r.URL.Query()
	if q.Get("filter") != "form" {
		return "", false
	}
	out := url.Values{}
	for name, values := range q {
		if name == "filter" || name == "cursor" || name == "from" {
			continue
		}
		for _, v := range values {
			if v == "" {
				continue
			}
			if f := translate[name]; f != nil {
				f(out, v)
				continue
			}
			out.Add(name, v)
		}
	}
	return address(r.URL.Path, out), true
}
