package safetest

import (
	"fmt"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"provaset/internal/model"
)

// Value is one field of an answer: a word or a list of words.
type Value struct {
	Text string
	List []string // nil for a word
}

// Answer holds the fields that a service has answered. A field that is missing is
// not known, which is another thing than an empty list.
type Answer map[string]Value

var versionRe = regexp.MustCompile(`^[0-9][0-9A-Za-z.+~_-]{0,40}$`)

// version keeps a version that looks like one.
func (a Answer) version(text string) {
	if versionRe.MatchString(text) {
		a["version"] = Value{Text: text}
	}
}

func noAnswer(cause error) error { return fmt.Errorf("%w: %w", ErrNoAnswer, cause) }

// clean makes text of a service safe to store and show.
func clean(s string, most int) string {
	var b strings.Builder
	for n := 0; len(s) > 0 && n < most; n++ {
		r, size := utf8.DecodeRuneInString(s)
		s = s[size:]
		if r == utf8.RuneError && size <= 1 || !unicode.IsPrint(r) {
			r = '?'
		}
		b.WriteRune(r)
	}
	return b.String()
}

// truth has three values: a field that is not known decides nothing.
type truth int

const (
	unknown truth = iota
	no
	yep
)

func truthOf(b bool) truth {
	if b {
		return yep
	}
	return no
}

// Operators of a clause.
const (
	OpHas       = "has"        // the list has one of the names
	OpHasNot    = "has_not"    // the list has none of them
	OpHasEnding = "has_ending" // a name of the list ends with one of them
	OpIs        = "is"         // the word is one of them
	OpInRange   = "in_range"   // the version is in one of the ranges
)

// clause compares one field. evidence is what was seen of it, and nothing more: of a
// list the names that were looked for.
func clause(c model.SafeClause, answers map[string]Answer, compare model.CompareFunc) (truth, *model.FactValue) {
	value, known := answers[c.Question][c.Field]
	if !known {
		return unknown, nil
	}
	seen := &model.FactValue{Path: "safe_test." + c.Question + "." + c.Field}
	switch c.Op {
	case OpHas, OpHasNot, OpHasEnding:
		if value.List == nil {
			return unknown, nil
		}
		found := []string{}
		for _, have := range value.List {
			for _, want := range c.Values {
				if have == want || c.Op == OpHasEnding && strings.HasSuffix(have, want) {
					found = append(found, have)
					break
				}
			}
		}
		if c.Op == OpHasNot {
			seen.Path += ".missing"
			seen.Value = c.Values
			return truthOf(len(found) == 0), seen
		}
		seen.Value = found
		return truthOf(len(found) > 0), seen
	case OpIs:
		if value.List != nil {
			return unknown, nil
		}
		seen.Value = value.Text
		for _, want := range c.Values {
			if value.Text == want {
				return yep, seen
			}
		}
		return no, seen
	case OpInRange:
		if value.List != nil || compare == nil {
			return unknown, nil
		}
		seen.Value = value.Text
		for _, r := range c.Ranges {
			inside := true
			if r.Introduced != "" {
				n, err := compare(model.SchemeGeneric, value.Text, r.Introduced)
				if err != nil {
					return unknown, nil
				}
				inside = n >= 0
			}
			if inside && r.Fixed != "" {
				n, err := compare(model.SchemeGeneric, value.Text, r.Fixed)
				if err != nil {
					return unknown, nil
				}
				inside = n < 0
			}
			if inside {
				return yep, seen
			}
		}
		return no, seen
	}
	return unknown, nil
}

// holds says whether one alternative of a condition is true, with what was seen.
func holds(c *model.SafeCondition, answers map[string]Answer, compare model.CompareFunc) (truth, []model.FactValue, *model.SafeAlternative) {
	if c == nil {
		return no, nil, nil
	}
	result := no
	for i := range c.Any {
		all := c.Any[i].All
		one, seen := yep, []model.FactValue{}
		for _, part := range all {
			t, value := clause(part, answers, compare)
			if value != nil {
				seen = append(seen, *value)
			}
			if t == no {
				one = no
				break
			}
			if t == unknown {
				one = unknown
			}
		}
		if len(all) > 0 && one == yep {
			return yep, seen, &c.Any[i]
		}
		if one == unknown {
			result = unknown
		}
	}
	return result, nil, nil
}

// classOf returns the class of the field that a clause reads.
func classOf(t *model.SafeTest, c model.SafeClause) (Class, bool) {
	for _, q := range t.Questions {
		if q.ID == c.Question {
			entry, ok := find(q.Kind, q.Name)
			class, there := entry.Fields[c.Field]
			return class, ok && there
		}
	}
	return "", false
}

// oneAnswer reports whether all clauses read the answer of one connection. Two
// connections to one address can end at two servers behind a load balancer, and what
// both say together is true of none of them.
func oneAnswer(all []model.SafeClause) bool {
	for _, c := range all {
		if c.Question != all[0].Question {
			return false
		}
	}
	return len(all) > 0
}

// onlyBehaviour reports whether no clause rests on what a service says of itself.
func onlyBehaviour(t *model.SafeTest, all []model.SafeClause) bool {
	for _, c := range all {
		if class, ok := classOf(t, c); !ok || class != Behaviour {
			return false
		}
	}
	return len(all) > 0
}
