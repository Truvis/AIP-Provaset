// Package kernelparts knows in which part of a kernel a flaw is, and says what a machine
// does with that part (docs/SPEC.md sections 5.4 and 7.5).
//
// The content brings one file, kernel.jsonl.gz: for every flaw that the kernel developers
// have recorded, the parts that its source files become, and the settings that they need.
// The machine says which parts it has, which are loaded, and with which settings its kernel
// was built. Both together give one of the states of model.UseState.
//
// Nothing here decides whether a machine has a flaw. "On the disk and not loaded" is no
// protection: an ordinary account or a device that somebody plugs in can have it loaded.
//
// It imports model, cve and kernels and nothing else from provaset.
package kernelparts

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"provaset/internal/cve"
	"provaset/internal/model"
)

// FormatVersion is the schema_version of the file.
const FormatVersion = "1.0"

const (
	maxTrees    = 64
	maxRules    = 200_000
	maxLine     = 4 << 20
	maxPerPlace = 2000
	maxSettings = 40
)

// Rule is one way of a source file into a kernel.
type Rule struct {
	// Part is the name of the part as a running kernel writes it, "" when the file can only
	// be built into the kernel itself.
	Part string `json:"part"`
	// Needs are the settings that have to be on for the part, and Piece those that the file
	// needs beside them to be in it. Both are without CONFIG_.
	Needs []string `json:"needs"`
	Piece []string `json:"piece"`
	// Unsure is true when the build rules have a condition that nobody could read. Then the
	// settings never prove that the file is not there.
	Unsure bool `json:"unsure"`
}

// Tree is a series of the kernel with its build rules.
type Tree struct {
	Name    string  `json:"name"`    // "6.12", or "el9" for Red Hat Enterprise Linux 9
	Version string  `json:"version"` // what was read: "6.12.123"
	Checked []Check `json:"checked"`
}

// Check is a real build of a distribution whose parts the rules named.
type Check struct {
	Distro  string `json:"distro"`
	Release string `json:"release"`
	Build   string `json:"build"`
	Parts   int    `json:"parts"`
	Named   int    `json:"named"`
	Denied  int    `json:"denied"`
}

// Map is the file. It is read-only.
type Map struct {
	Trees  []Tree
	rules  []Rule
	places []place
	byID   map[cve.ID]int32
}

// place is one way of some files through all trees.
type place struct {
	usual []int32
	other []otherPlace
}

type otherPlace struct {
	trees uint64 // a bit for each
	rules []int32
}

type header struct {
	Kind          model.BundleKind `json:"kind"`
	SchemaVersion string           `json:"schema_version"`
	Feed          string           `json:"feed"`
	FeedTime      time.Time        `json:"feed_time"`
	URL           string           `json:"url"`
	Licence       string           `json:"licence"`
	Trees         []Tree           `json:"trees"`
	Rules         int              `json:"rules"`
}

type line struct {
	IDs   []string `json:"ids"`
	Rules []int32  `json:"rules"`
	Else  []struct {
		Trees []int   `json:"trees"`
		Rules []int32 `json:"rules"`
	} `json:"else"`
}

var (
	strict    = json.JoinOptions(json.RejectUnknownMembers(true), jsontext.AllowDuplicateNames(false), jsontext.AllowInvalidUTF8(false))
	treeRE    = regexp.MustCompile(`^(el)?[0-9]{1,3}(\.[0-9]{1,3})?$`)
	partRE    = regexp.MustCompile(`^[A-Za-z0-9_.+@,-]{1,100}$`)
	settingRE = regexp.MustCompile(`^[A-Za-z0-9_]{1,120}$`)
)

// Parse reads the unpacked file and holds it against its entry in the index. One bad line
// makes the file a bad one: without it a part would be looked up in the wrong place.
func Parse(entry model.Bundle, raw []byte) (*Map, error) {
	if len(raw) == 0 || raw[len(raw)-1] != '\n' {
		return nil, errors.New("the last line does not end with a line feed")
	}
	head, rest, _ := bytes.Cut(raw, []byte{'\n'})
	var h header
	if err := json.Unmarshal(head, &h, strict); err != nil {
		return nil, fmt.Errorf("header: %w", err)
	}
	switch {
	case h.Kind != model.BundleKernel || h.SchemaVersion != FormatVersion:
		return nil, fmt.Errorf("header: kind %q of version %q is not known here", clip(string(h.Kind)), clip(h.SchemaVersion))
	case h.Feed != entry.Feed || h.URL != entry.URL || h.Licence != entry.Licence || !h.FeedTime.Equal(entry.FeedTime):
		return nil, errors.New("header: feed, feed_time, url or licence is not that of the index")
	case len(h.Trees) == 0 || len(h.Trees) > maxTrees:
		return nil, fmt.Errorf("header: %d trees", len(h.Trees))
	case h.Rules < 1 || h.Rules > maxRules:
		return nil, fmt.Errorf("header: %d rules", h.Rules)
	}
	names := map[string]bool{}
	for _, t := range h.Trees {
		if !treeRE.MatchString(t.Name) || names[t.Name] {
			return nil, fmt.Errorf("header: tree %q", clip(t.Name))
		}
		names[t.Name] = true
	}
	if n := bytes.Count(rest, []byte{'\n'}); n != entry.Records || n <= h.Rules {
		return nil, fmt.Errorf("the file has %d lines after the header, the index says %d and %d of them are rules", n, entry.Records, h.Rules)
	}
	m := &Map{Trees: h.Trees, rules: make([]Rule, 0, h.Rules), places: make([]place, 0, entry.Records-h.Rules), byID: make(map[cve.ID]int32, 4*(entry.Records-h.Rules))}
	known := map[string]string{} // one copy of each word
	word := func(s string) string {
		if k, ok := known[s]; ok {
			return k
		}
		s = strings.Clone(s)
		known[s] = s
		return s
	}
	for number := 2; len(rest) > 0; number++ {
		var text []byte
		text, rest, _ = bytes.Cut(rest, []byte{'\n'})
		if len(text) > maxLine {
			return nil, fmt.Errorf("line %d is longer than 4 MB", number)
		}
		var err error
		if len(m.rules) < h.Rules {
			err = m.rule(text, word)
		} else {
			err = m.place(text)
		}
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", number, err)
		}
	}
	return m, nil
}

func (m *Map) rule(text []byte, word func(string) string) error {
	var r Rule
	if err := json.Unmarshal(text, &r, strict); err != nil {
		return err
	}
	if r.Part != "" && !partRE.MatchString(r.Part) {
		return fmt.Errorf("the part %q", clip(r.Part))
	}
	r.Part = word(r.Part)
	for _, list := range [][]string{r.Needs, r.Piece} {
		if len(list) > maxSettings {
			return fmt.Errorf("%d settings", len(list))
		}
		for i, s := range list {
			if !settingRE.MatchString(s) {
				return fmt.Errorf("the setting %q", clip(s))
			}
			list[i] = word(s)
		}
	}
	m.rules = append(m.rules, r)
	return nil
}

func (m *Map) place(text []byte) error {
	var l line
	if err := json.Unmarshal(text, &l, strict); err != nil {
		return err
	}
	check := func(list []int32) error {
		if len(list) > maxPerPlace {
			return fmt.Errorf("%d rules", len(list))
		}
		for _, n := range list {
			if n < 0 || int(n) >= len(m.rules) {
				return fmt.Errorf("there is no rule %d", n)
			}
		}
		return nil
	}
	p := place{usual: slices.Clip(l.Rules)}
	if err := check(l.Rules); err != nil {
		return err
	}
	seen := uint64(0)
	for _, e := range l.Else {
		o := otherPlace{rules: slices.Clip(e.Rules)}
		if err := check(e.Rules); err != nil {
			return err
		}
		for _, t := range e.Trees {
			if t < 0 || t >= len(m.Trees) || seen&(1<<t) != 0 {
				return fmt.Errorf("there is no tree %d, or it stands twice", t)
			}
			seen |= 1 << t
			o.trees |= 1 << t
		}
		p.other = append(p.other, o)
	}
	if len(l.IDs) == 0 {
		return errors.New("it names no flaw")
	}
	at := int32(len(m.places))
	m.places = append(m.places, p)
	for _, s := range l.IDs {
		id, err := cve.Parse([]byte(s))
		if err != nil {
			return fmt.Errorf("%q: %w", clip(s), err)
		}
		if _, twice := m.byID[id]; twice {
			return fmt.Errorf("%s stands twice", id)
		}
		m.byID[id] = at
	}
	return nil
}

// Len is the number of flaws in the file.
func (m *Map) Len() int {
	if m == nil {
		return 0
	}
	return len(m.byID)
}

// Rules returns the ways of the files of a flaw into a kernel of a tree. ok is false when
// the file does not know the flaw. An empty list means that none of its files ever becomes
// a part of a kernel.
func (m *Map) Rules(id string, tree int) (out []Rule, ok bool) {
	c, valid := cve.ParseCVE(id)
	if m == nil || !valid || tree < 0 || tree >= len(m.Trees) {
		return nil, false
	}
	at, ok := m.byID[c]
	if !ok {
		return nil, false
	}
	p := m.places[at]
	list := p.usual
	for _, o := range p.other {
		if o.trees&(1<<tree) != 0 {
			list = o.rules
		}
	}
	for _, n := range list {
		out = append(out, m.rules[n])
	}
	return out, true
}

func clip(s string) string {
	if len(s) > 60 {
		return s[:60] + "..."
	}
	return s
}
