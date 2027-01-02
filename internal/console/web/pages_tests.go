package web

import (
	"net/http"
	"net/netip"
	"slices"
	"strings"

	"provaset/internal/console/core"
	"provaset/internal/policy"
)

// Where real tests run (docs/REAL_TESTS.md section 4), as a part of the page about the content.
// Tests that ask run everywhere. Those that touch the program with the flaw run where an admin
// has switched them on, for a tag or a network. Everything else that the rules can say is set
// through the API, and stands in the list here.

// testsPart is this part of the page.
type testsPart struct {
	Form   *Form // nil for who may not switch
	Rows   []testRuleRow
	Fields map[string]Field
}

// testRuleRow is what one rule says about one kind of test.
type testRuleRow struct {
	Where, Kind, State, Reason, Until string
	// Off is the place of a rule that this page can take away, "" for another one.
	Off string
}

var testKinds = map[policy.Function]string{policy.TestsAsk: "Ask", policy.TestsTouch: "Touch"}

func (s *Server) testsPart(r *Request, form *Form) (*testsPart, error) {
	rules, err := s.opts.Services.Scans.TestRules(r.Context(), r.Principal)
	if err != nil {
		return nil, err
	}
	admin := r.Principal.Roles.Has(core.RoleAdmin)
	out := &testsPart{}
	for _, x := range rules.Policies {
		for _, f := range policy.Functions() {
			on, set := x.Set[f.Function]
			if !set {
				continue
			}
			row := testRuleRow{Where: testPlace(x.At), Kind: testKinds[f.Function], State: map[bool]string{true: "On", false: "Off"}[on], Reason: core.Visible(x.Reason, 200), Until: "Always"}
			if !x.Until.IsZero() {
				row.Until = "Until " + longDay(x.Until)
				if r.Now.After(x.Until) {
					row.Until, row.State = "Ended "+longDay(x.Until), "As everywhere"
				}
			}
			if admin && f.Function == policy.TestsTouch && on {
				row.Off = core.Visible(x.At, 300)
			}
			out.Rows = append(out.Rows, row)
		}
	}
	if !admin {
		return out, nil
	}
	if form == nil {
		form = NewForm(nil)
	}
	out.Form = form
	out.Fields = map[string]Field{
		"at":     form.Field(Field{ID: "tests-at", Label: "Machines", Type: "select", Options: []Option{{Value: policy.Tag, Text: "With the tag"}, {Value: policy.Network, Text: "In the network"}}}),
		"name":   form.Field(Field{ID: "tests-name", Label: "Tag or network", Required: true, MaxLength: 200, Hint: "Such as web, or 10.1.0.0/16."}),
		"reason": form.Field(Field{ID: "tests-reason", Label: "Why", Required: true, MaxLength: 200}),
		"until":  form.Field(Field{ID: "tests-until", Label: "Until", Type: "date", Hint: "Empty: always."}),
	}
	return out, nil
}

// testPlace is the place of a rule in words.
func testPlace(at string) string {
	kind, name, _ := strings.Cut(at, ":")
	name = core.Visible(name, 200)
	switch kind {
	case policy.Organisation:
		return "Everywhere"
	case policy.Network:
		return "Network " + name
	case policy.Tag:
		return "Tag " + name
	case policy.Device:
		return "Machine " + name
	}
	return core.Visible(at, 200)
}

// testsTouchOn switches the tests that touch on for a tag or a network. The service asks for the
// role and for a fresh proof again.
func (s *Server) testsTouchOn(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	form.Lead = "Nothing was switched on."
	form.Name("tests-name", "policies", "the tag or network")
	form.Name("tests-reason", "reason", "the reason")
	form.Name("tests-until", "until", "the last day")
	var problems core.Problems
	name := form.Get("tests-name")
	rule := policy.Rule{At: policy.Tag + ":" + name, Set: map[policy.Function]bool{policy.TestsTouch: true}, Reason: form.Get("tests-reason"), Until: form.DateEnd("tests-until", &problems, "until")}
	if name == "" {
		problems.Addf("policies", "Name a tag or a network.")
	} else if form.Is("tests-at", policy.Network) {
		p, err := netip.ParsePrefix(name)
		if err != nil {
			problems.Addf("policies", "This is no network. Write it as 10.1.0.0/16.")
		}
		rule.At = policy.Network + ":" + p.Masked().String()
	}
	if rule.Reason == "" {
		problems.Addf("reason", "Say why. The audit log keeps it.")
	}
	if !rule.Until.IsZero() && !rule.Until.After(r.Now) {
		problems.Addf("until", "This day is over.")
	}
	if err = problems.Err(); err == nil {
		err = s.changeTests(r, func(list []policy.Rule) ([]policy.Rule, error) {
			for _, x := range list {
				if on, set := x.Set[policy.TestsTouch]; set && !on && strings.EqualFold(x.At, rule.At) && (x.Until.IsZero() || r.Now.Before(x.Until)) {
					return nil, core.Invalidf("policies", "Another rule keeps these tests away from there: %s.", core.Visible(strings.TrimSuffix(x.Reason, "."), 200))
				}
			}
			return append(withoutTouch(list, rule.At), rule), nil
		})
	}
	if err == nil {
		return s.Done(w, r, "/settings/content#tests", Flash{Lead: "Tests that touch are on. " + testPlace(rule.At) + ".", Text: "They run with the next scan."})
	}
	if form.Refuse(err) {
		return s.contentPage(w, r, statusOf(err), form)
	}
	return err
}

// testsTouchOff takes such a rule away. Nothing touches these machines then, unless another rule
// says so.
func (s *Server) testsTouchOff(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	at := form.Get("at")
	err = s.changeTests(r, func(list []policy.Rule) ([]policy.Rule, error) { return withoutTouch(list, at), nil })
	if err != nil {
		return err
	}
	return s.Done(w, r, "/settings/content#tests", Flash{Lead: "Tests that touch are off. " + testPlace(at) + "."})
}

func (s *Server) changeTests(r *Request, change func([]policy.Rule) ([]policy.Rule, error)) error {
	rules, err := s.opts.Services.Scans.TestRules(r.Context(), r.Principal)
	if err != nil {
		return err
	}
	list, err := change(slices.Clone(rules.Policies))
	if err != nil {
		return err
	}
	_, err = s.opts.Services.Scans.SetTestRules(r.Context(), r.Principal, list)
	return err
}

// withoutTouch takes "touch is on" away from the rules of one place, and leaves what else they
// say. A rule that keeps the tests away from a place stays.
func withoutTouch(list []policy.Rule, at string) (out []policy.Rule) {
	for _, x := range list {
		if on := x.Set[policy.TestsTouch]; strings.EqualFold(x.At, at) && on {
			if len(x.Set) == 1 {
				continue
			}
			rest := map[policy.Function]bool{}
			for f, v := range x.Set {
				if f != policy.TestsTouch {
					rest[f] = v
				}
			}
			x.Set = rest
		}
		out = append(out, x)
	}
	return out
}
