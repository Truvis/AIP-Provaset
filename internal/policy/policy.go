// Package policy decides which function of the scanner is used where
// (docs/SCAN_CONTROL.md section 4). It has the first two functions of the catalogue, those
// of the real tests (docs/REAL_TESTS.md section 4), and the resolver in the order of
// section 4.2. The other functions, locks and levels of care come with stage 6.
//
// It opens nothing and knows no machine: the caller says what it knows about one.
package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Function is a switch of the catalogue. One that is not in Functions does not exist.
type Function string

const (
	TestsAsk   Function = "tests.ask"
	TestsTouch Function = "tests.touch"
)

// Entry describes a function.
type Entry struct {
	Function Function
	Label    string
	On       bool // the built-in default
	Risk     int  // 1 to 3, docs/SCAN_CONTROL.md section 4.6
	// Narrow: it can be switched on for a network, a tag or a device only.
	Narrow bool
}

// Functions is the catalogue.
func Functions() []Entry {
	return []Entry{
		{TestsAsk, "Real tests that ask: an ordinary request to see whether a door is open", true, 1, false},
		{TestsTouch, "Real tests that touch: unusual and harmless input for the program with the flaw", false, 3, true},
	}
}

func entry(f Function) (Entry, bool) {
	list := Functions()
	i := slices.IndexFunc(list, func(e Entry) bool { return e.Function == f })
	if i < 0 {
		return Entry{}, false
	}
	return list[i], true
}

// Places, from wide to narrow.
const (
	Organisation = "organisation"
	Network      = "network"
	Kind         = "kind"
	Tag          = "tag"
	Device       = "device"
)

var places = []string{Organisation, Network, Kind, Tag, Device}

// Format is the version of the file (docs/SCAN_CONTROL.md section 4.7).
const Format = "provaset-control/1"

const (
	maxFile  = 1 << 20
	maxRules = 10000
	maxText  = 200
)

// Rules is the file with what a person has switched.
type Rules struct {
	Version string `json:"version" yaml:"version"`
	// Tags names the targets of each tag, for the command line, which knows no tags. The
	// console has its own.
	Tags     map[string][]string `json:"tags,omitempty" yaml:"tags"`
	Policies []Rule              `json:"policies" yaml:"policies"`
}

// Rule switches functions at one place.
type Rule struct {
	// At is "organisation", "network:10.1.0.0/16", "kind:printer", "tag:env:prod" or
	// "device:ssh://scan@10.1.2.3".
	At  string            `json:"at" yaml:"at"`
	Set map[Function]bool `json:"set" yaml:"set"`
	// Reason is needed when less is checked and when more is risked.
	Reason string `json:"reason" yaml:"reason"`
	// Until ends the rule. Zero means never.
	Until time.Time `json:"until,omitzero" yaml:"until"`
}

func (r Rule) place() (place, name string) {
	place, name, _ = strings.Cut(r.At, ":")
	return place, name
}

// Subject is what the caller knows about a machine.
type Subject struct {
	Target string
	// Address is where the machine was reached. An address that is not known counts as one
	// that every network with an "off" has.
	Address netip.Addr
	Kind    string
	Tags    []string
}

// Decision is the answer for one function, with the one who gave it.
type Decision struct {
	On bool
	// Why says who decided: "built in", or the place and the reason of a rule.
	Why string
}

// Decide finds the value of a function for a machine. Rules may be nil.
func (r *Rules) Decide(f Function, s Subject, now time.Time) Decision {
	e, ok := entry(f)
	if !ok {
		return Decision{Why: "there is no such function"}
	}
	out := Decision{On: e.On, Why: "built in"}
	if r == nil {
		return out
	}
	for _, place := range places {
		var always, ending []Rule
		for _, x := range r.Policies {
			at, name := x.place()
			on, set := x.Set[f]
			if at != place || !set || !x.Until.IsZero() && !now.Before(x.Until) || !r.fits(at, name, on, s) {
				continue
			}
			if x.Until.IsZero() {
				always = append(always, x)
			} else {
				ending = append(ending, x)
			}
		}
		if len(ending) > 0 {
			always = ending // a rule with an end replaces the others of its place
		}
		for i, x := range always {
			// Off is the safe side of both functions, so one "off" wins.
			if on := x.Set[f]; i == 0 || !on {
				out = Decision{on, why(x)}
			}
		}
	}
	return out
}

func why(r Rule) string {
	if r.Reason == "" {
		return "the rule for " + r.At
	}
	return "the rule for " + r.At + ": " + r.Reason
}

func (r *Rules) fits(place, name string, on bool, s Subject) bool {
	switch place {
	case Organisation:
		return true
	case Network:
		prefix, err := netip.ParsePrefix(name)
		if err != nil || !s.Address.IsValid() {
			return !on
		}
		return prefix.Contains(s.Address.Unmap())
	case Kind:
		return s.Kind == name
	case Tag:
		return slices.ContainsFunc(s.Tags, func(t string) bool { return strings.EqualFold(t, name) }) || slices.Contains(r.Tags[name], s.Target)
	case Device:
		return s.Target == name
	}
	return false
}

// Check says what is wrong with the rules. tags is false for a caller that does not know
// the tags of its machines: a rule about a tag then needs its members in the file, or
// nobody would notice that it holds for nothing.
func (r *Rules) Check(tags bool) error {
	if r.Version != Format {
		return fmt.Errorf("version has to be %q", Format)
	}
	if len(r.Policies) > maxRules {
		return fmt.Errorf("%d rules, at most %d", len(r.Policies), maxRules)
	}
	for i, x := range r.Policies {
		if err := x.check(); err != nil {
			return fmt.Errorf("rule %d: %w", i+1, err)
		}
		if at, name := x.place(); at == Tag && !tags && len(r.Tags[name]) == 0 {
			return fmt.Errorf("rule %d: nobody says which machines have the tag %q. List them under tags", i+1, name)
		}
	}
	return nil
}

func (r Rule) check() error {
	place, name := r.place()
	switch {
	case !slices.Contains(places, place):
		return fmt.Errorf("at is %q. It begins with one of %s", cut(r.At), strings.Join(places, ", "))
	case (place == Organisation) != (name == ""):
		return fmt.Errorf("%s needs %s", place, map[bool]string{true: "no name", false: "a name behind a colon"}[place == Organisation])
	case len(r.Set) == 0:
		return errors.New("it sets nothing")
	case len([]rune(r.Reason)) > maxText || strings.ContainsFunc(r.Reason, func(c rune) bool { return c < 0x20 || c == 0x7f }):
		return fmt.Errorf("the reason is one line of at most %d characters", maxText)
	}
	if place == Network {
		p, err := netip.ParsePrefix(name)
		if err != nil || p != p.Masked() {
			return fmt.Errorf("%q is no network, such as 10.1.0.0/16", cut(name))
		}
	}
	for f, on := range r.Set {
		e, ok := entry(f)
		switch {
		case !ok:
			return fmt.Errorf("there is no function %q", cut(string(f)))
		case on && e.Narrow && place != Network && place != Tag && place != Device:
			return fmt.Errorf("%s can be switched on for a network, a tag or a device, and not for %s", f, place)
		case on != e.On && strings.TrimSpace(r.Reason) == "":
			return fmt.Errorf("%s needs a reason", f)
		}
	}
	return nil
}

func cut(s string) string {
	if r := []rune(s); len(r) > 60 {
		return string(r[:60]) + "..."
	}
	return s
}

// Read reads a file for the command line. Unknown words are errors.
func Read(path string) (*Rules, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxFile {
		return nil, fmt.Errorf("%s is larger than 1 MB", path)
	}
	r, err := Parse(raw, false)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return r, nil
}

// Parse reads the rules from YAML or JSON and checks them.
func Parse(raw []byte, tags bool) (*Rules, error) {
	var r Rules
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&r); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("the file is empty")
		}
		return nil, err
	}
	if err := dec.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return nil, errors.New("there is more than one YAML document")
	}
	if err := r.Check(tags); err != nil {
		return nil, err
	}
	return &r, nil
}

// JSON writes the rules for the store of the console.
func (r *Rules) JSON() ([]byte, error) { return json.Marshal(r) }
