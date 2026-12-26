package safetest

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// Function is the name of the switch in the catalogue of functions
// (docs/SCAN_CONTROL.md section 4). It is off until somebody switches it on for a
// network or a tag.
const Function = "ask.safe_tests"

// Description is its entry for the catalogue: what it does, its values from the safe
// side with the default first, where it can be set, and what the step away can cost.
var Description = struct {
	Name, Does string
	Values     []string
	Where, On  []string
	Risk       string
}{
	Name: Function, Does: "Ask a service the harmless questions of a detection, to see from outside whether a flaw is there",
	Values: []string{"off", "on"},
	Where:  []string{"organisation", "network", "kind", "tag", "device"},
	On:     []string{"network", "tag"},
	Risk:   "D2",
}

// functionCare is the level of care of docs/SCAN_CONTROL.md 4.4.
const functionCare = "care.level"

// careLevels from the safe side.
var careLevels = []string{"lists-only", "careful", "normal", "thorough"}

// neverKinds are kinds of devices on which no rule can switch the function on.
var neverKinds = []string{"controller", "medical"}

var neverTags = []string{"careful", "industrial", "medical"}

// Rules is the part of a file provaset-control/1 (docs/research/control/control.md
// 2.9) that this function needs: networks, devices with their marks, and policies.
type Rules struct {
	Format   string    `yaml:"format"`
	Networks []network `yaml:"networks"`
	Devices  []marked  `yaml:"devices"`
	Policies []policy  `yaml:"policies"`
}

type network struct {
	Name   string   `yaml:"name"`
	Ranges []string `yaml:"ranges"`

	prefixes []netip.Prefix
}

type marked struct {
	Name    string   `yaml:"name"`
	Address string   `yaml:"address"`
	Kind    string   `yaml:"kind"`
	Tags    []string `yaml:"tags"`

	addr netip.Addr
}

type policy struct {
	Name      string              `yaml:"name"`
	AppliesTo []map[string]string `yaml:"applies_to"`
	Settings  map[string]string   `yaml:"settings"`
}

// ParseRules reads a file of rules. Unknown words are errors, so that a typing
// mistake cannot leave a function on or a protection out.
func ParseRules(data []byte) (*Rules, error) {
	var r Rules
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&r); err != nil {
		return nil, fmt.Errorf("rules: %w", err)
	}
	if err := dec.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return nil, errors.New("rules: more than one document")
	}
	var bad []string
	problem := func(format string, args ...any) { bad = append(bad, fmt.Sprintf(format, args...)) }
	if r.Format != "provaset-control/1" {
		problem("format has to be provaset-control/1")
	}
	names := map[string]bool{}
	for i := range r.Networks {
		n := &r.Networks[i]
		if n.Name == "" || names[n.Name] {
			problem("networks[%d]: the name %q is empty or there twice", i, n.Name)
		}
		names[n.Name] = true
		for _, text := range n.Ranges {
			p, err := netip.ParsePrefix(text)
			if err != nil {
				problem("network %s: %q is no range such as 10.2.0.0/16", n.Name, text)
				continue
			}
			n.prefixes = append(n.prefixes, p.Masked())
		}
	}
	devices := map[string]bool{}
	for i := range r.Devices {
		d := &r.Devices[i]
		addr, err := netip.ParseAddr(d.Address)
		if err != nil {
			problem("device %s: %q is no address", d.Name, d.Address)
		}
		d.addr = addr.Unmap()
		devices[d.Name] = true
	}
	for _, p := range r.Policies {
		for _, where := range p.AppliesTo {
			for place, name := range where {
				switch {
				case !slices.Contains(Description.Where, place):
					problem("policy %s: no place is called %q", p.Name, place)
				case place == "network" && !names[name]:
					problem("policy %s: no network is called %q", p.Name, name)
				case place == "device" && !devices[name]:
					problem("policy %s: no device is called %q", p.Name, name)
				}
				if on(p.Settings[Function]) && !slices.Contains(Description.On, place) {
					problem("policy %s: %s is switched on for a network or a tag, not for %s", p.Name, Function, place)
				}
			}
		}
		for name, value := range p.Settings {
			switch {
			case name == Function && !on(value) && !off(value):
				problem("policy %s: %s is on or off, not %q", p.Name, name, value)
			case name == functionCare && !slices.Contains(careLevels, value):
				problem("policy %s: %s is one of %s", p.Name, name, strings.Join(careLevels, ", "))
			case name != Function && name != functionCare:
				problem("policy %s: this version knows %s and %s, not %q", p.Name, functionCare, Function, name)
			}
		}
	}
	if len(bad) > 0 {
		return nil, fmt.Errorf("rules: %s", strings.Join(bad, "; "))
	}
	return &r, nil
}

func on(v string) bool  { return v == "on" || v == "true" }
func off(v string) bool { return v == "off" || v == "false" }

// Decision says whether a device may be asked, and who said so.
type Decision struct {
	Allowed bool
	Reason  string
}

// Decide finds the value of the function for one device. The narrower place counts,
// and of two answers at one place the safer one. nil Rules switch nothing on.
func (r *Rules) Decide(address netip.Addr) Decision {
	address = address.Unmap()
	if r == nil {
		return Decision{Reason: "switched off: no rule switches " + Function + " on"}
	}
	var kind string
	var tags, names, inside []string
	for _, d := range r.Devices {
		if d.addr != address {
			continue
		}
		names, tags = append(names, d.Name), append(tags, d.Tags...)
		if kind == "" || slices.Contains(neverKinds, d.Kind) {
			kind = d.Kind
		}
	}
	for _, n := range r.Networks {
		if slices.ContainsFunc(n.prefixes, func(p netip.Prefix) bool { return p.Contains(address) }) {
			inside = append(inside, n.Name)
		}
	}
	if slices.Contains(neverKinds, kind) {
		return Decision{Reason: fmt.Sprintf("never on a device of the kind %s", kind)}
	}
	for _, tag := range tags {
		_, value, found := strings.Cut(tag, ":")
		for _, word := range neverTags {
			if strings.EqualFold(tag, word) || found && strings.EqualFold(value, word) {
				return Decision{Reason: fmt.Sprintf("never on a device with the mark %s", tag)}
			}
		}
	}
	here := map[string][]string{"organisation": {"all"}, "network": inside, "kind": {kind}, "tag": tags, "device": names}
	level, levelBy := "careful", "built in"
	allowed, by := false, "nobody"
	for _, place := range Description.Where { // from wide to narrow
		var levels []int
		var answers []bool
		var levelName, answerName string
		for _, p := range r.Policies {
			for _, where := range p.AppliesTo {
				if name, there := where[place]; !there || !slices.Contains(here[place], name) {
					continue
				}
				if v, given := p.Settings[functionCare]; given {
					if levels = append(levels, slices.Index(careLevels, v)); slices.Min(levels) == levels[len(levels)-1] {
						levelName = p.Name
					}
				}
				if v, given := p.Settings[Function]; given {
					if answers = append(answers, on(v)); !on(v) || len(answers) == 1 {
						answerName = p.Name
					}
				}
			}
		}
		if len(levels) > 0 {
			level, levelBy = careLevels[slices.Min(levels)], fmt.Sprintf("%q at %s", levelName, place)
		}
		if len(answers) > 0 {
			allowed, by = !slices.Contains(answers, false), fmt.Sprintf("%q at %s", answerName, place)
		}
	}
	switch {
	case !allowed:
		return Decision{Reason: fmt.Sprintf("switched off: %s by %s", Function, by)}
	case slices.Index(careLevels, level) < slices.Index(careLevels, "normal"):
		return Decision{Reason: fmt.Sprintf("never on a device with the level %s (%s)", level, levelBy)}
	}
	return Decision{Allowed: true, Reason: fmt.Sprintf("switched on by %s", by)}
}
