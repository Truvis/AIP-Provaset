package web

import (
	"net/url"
	"slices"
	"strings"

	"provaset/internal/console/core"
)

// Query is the filter of a list as the address bar has it, for the filter bar
// and the links of the page. It never has a cursor.
type Query url.Values

// Get is the first value of a parameter, "" without one.
func (q Query) Get(name string) string { return url.Values(q).Get(name) }

// Has reports whether a parameter has a value, for boxes that are ticked.
func (q Query) Has(name, value string) bool { return slices.Contains(q[name], value) }

// Encode is the query without the question mark. A form sends it as "filter".
func (q Query) Encode() string { return url.Values(q).Encode() }

// With is the query with one parameter replaced, for example the link of a
// column that sorts. An empty value removes the parameter.
func (q Query) With(name, value string) string {
	out := url.Values{}
	for k, v := range q {
		if k != name {
			out[k] = v
		}
	}
	if value != "" {
		out.Set(name, value)
	}
	return out.Encode()
}

// queryOf reads the query of the request without the cursor. What the page
// sets by itself is in defaults, and only counts for parameters that are not
// there: a page never hides which filter it uses.
func queryOf(r *Request, defaults url.Values) Query {
	q := r.URL.Query()
	q.Del("cursor")
	for name, v := range defaults {
		if !q.Has(name) {
			q[name] = v
		}
	}
	return Query(q)
}

// next is the address of the following page of a list, "" on the last one.
func next(r *Request, cursor string) string {
	if cursor == "" {
		return ""
	}
	q := r.URL.Query()
	q.Set("cursor", cursor)
	return r.URL.Path + "?" + q.Encode()
}

// sorting reads sort and order. An order that nobody asked for is the usual one
// of that sort.
func sorting[S ~string](q Query, known []S, usual S, descending ...S) (S, core.Order, error) {
	sort := S(q.Get("sort"))
	if sort == "" {
		sort = usual
	}
	if !slices.Contains(known, sort) {
		return sort, core.Ascending, core.Invalidf("sort", "There is no order %q.", core.Visible(string(sort), 40))
	}
	switch q.Get("order") {
	case "":
		return sort, core.Order(slices.Contains(descending, sort)), nil
	case "asc":
		return sort, core.Ascending, nil
	case "desc":
		return sort, core.Descending, nil
	}
	return sort, core.Ascending, core.Invalidf("order", "The order is asc or desc.")
}

func findingSort(q Query, usual core.FindingSort) (core.FindingSort, core.Order, error) {
	return sorting(q, core.FindingSorts(), usual, core.SortFindingUrgency, core.SortFindingPriority, core.SortFindingFirstSeen, core.SortFindingLastSeen, core.SortFindingClosed)
}

// pick reads a parameter that has one of a few values.
func pick(q Query, name, usual string, known ...string) (string, error) {
	v := q.Get(name)
	if v == "" {
		return usual, nil
	}
	if !slices.Contains(known, v) {
		return "", core.Invalidf(name, "%q is not one of: %s.", core.Visible(v, 40), strings.Join(known, ", "))
	}
	return v, nil
}

// only refuses parameters that a page does not know, so that a mistyped
// filter does not show everything.
func only(q Query, known ...string) error {
	for name := range q {
		if !slices.Contains(known, name) && name != "limit" {
			return core.Invalidf(name, "This page has no filter %q.", core.Visible(name, 40))
		}
	}
	return nil
}
