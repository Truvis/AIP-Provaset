package core

import (
	"crypto/rand"
	"strings"
	"time"
)

// Page sizes. Every list is paged (CONSOLE.md section 5, limits).
const (
	DefaultPageSize = 50
	MaxPageSize     = 200
)

// Page asks for one page of a list.
type Page struct {
	// Cursor is List.Next of the page before. Empty means the first page. It
	// is opaque. A cursor that does not fit the list or its sort order is an
	// error of code invalid with field "cursor".
	Cursor string
	// Limit is the number of rows. Zero means DefaultPageSize. More than
	// MaxPageSize is cut to MaxPageSize.
	Limit int
}

// Size is the number of rows to return.
func (p Page) Size() int {
	switch {
	case p.Limit <= 0:
		return DefaultPageSize
	case p.Limit > MaxPageSize:
		return MaxPageSize
	}
	return p.Limit
}

// List is one page of rows. Rows that are added or removed while somebody
// pages never repeat or hide the rows around them.
type List[T any] struct {
	Items []T `json:"items"`
	// Next is the cursor of the following page. Empty on the last page.
	Next string `json:"next,omitempty"`
}

// Order is the direction of a sort.
type Order bool

const (
	Ascending  Order = false
	Descending Order = true
)

// NewID returns a random id: 26 lower-case letters and digits, 130 bits. It
// is safe in a URL, a file name and a command line.
func NewID() string { return strings.ToLower(rand.Text()) }

// ValidID reports whether s has the form of an id. A route checks it before
// it asks the store.
func ValidID(s string) bool {
	if len(s) != 26 {
		return false
	}
	for i := range len(s) {
		if c := s[i]; (c < 'a' || c > 'z') && (c < '2' || c > '7') {
			return false
		}
	}
	return true
}

// Day is a UTC calendar day, "2026-12-25".
type Day string

// DayOf returns the UTC day of t.
func DayOf(t time.Time) Day { return Day(t.UTC().Format(time.DateOnly)) }

// EndOfDay is the last second of the day of a time, in UTC. It is what people
// mean when a date is the last one: a target date, the end of an exception.
func EndOfDay(t time.Time) time.Time {
	y, m, d := t.UTC().Date()
	return time.Date(y, m, d, 23, 59, 59, 0, time.UTC)
}

// Time is the start of the day. It is zero for a value that is no day.
func (d Day) Time() time.Time {
	t, _ := time.Parse(time.DateOnly, string(d))
	return t
}
