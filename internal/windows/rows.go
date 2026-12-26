package windows

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"time"

	"provaset/internal/cve"
	"provaset/internal/model"
)

const (
	formatVersion = "1.3"
	maxLineBytes  = 4 << 20
	maxRawBytes   = 64 << 20
)

// File holds the rows about one release of Windows.
type File struct {
	Distro, Release string
	Feed, URL       string
	Licence         string
	FeedTime        time.Time

	line    [3]int
	months  []monthly             // ascending
	lines   map[string]*statement // by package: "windows-x64", "windows-core-x64"
	history history               // empty in a file made from the CVE List alone
	days    []daily               // ascending. Empty in a file that does not know when an update came out
}

// monthly is one cumulative update and the month in which it came out.
type monthly struct {
	update int
	month  string // "2026-12"
}

// quarter reports whether the build is a baseline of the hotpatch calendar:
// machines on that track install the updates of January, April, July and
// October in full.
func (m monthly) quarter() bool {
	return slices.Contains([]string{"01", "04", "07", "10"}, m.month[5:])
}

type statement struct {
	fixed map[int][]cve.ID // number of the first repaired update
	open  []cve.ID         // the record names the release and no usable build
	more  extra            // empty in a file made from the CVE List alone
}

type header struct {
	Kind          string            `json:"kind"`
	SchemaVersion string            `json:"schema_version"`
	Distro        string            `json:"distro"`
	Release       string            `json:"release"`
	Ecosystem     string            `json:"ecosystem"`
	PackageKind   string            `json:"package_kind"`
	Feed          string            `json:"feed"`
	FeedTime      time.Time         `json:"feed_time"`
	URL           string            `json:"url"`
	Licence       string            `json:"licence"`
	Line          string            `json:"line"`
	Months        map[string]string `json:"months"`
	// Only in a file that Microsoft's own documents and pages were read for.
	CompletedFrom []string       `json:"completed_from,omitempty"`
	Updates       []int          `json:"updates,omitempty"`
	Hotpatches    map[string]int `json:"hotpatches,omitempty"`
	// Days says when each cumulative update came out. Only for the rule of the day (day.go).
	Days map[string]string `json:"days,omitempty"`
}

type packageLine struct {
	Package      string              `json:"package"`
	Fixed        map[string][]string `json:"fixed,omitempty"`
	Hotpatch     map[string][]string `json:"hotpatch,omitempty"`
	HotpatchKB   map[string][]string `json:"hotpatch_kb,omitempty"`
	PackageKB    map[string][]string `json:"package_kb,omitempty"`
	Step         []string            `json:"step,omitempty"`
	Day          map[string][]string `json:"day,omitempty"`
	Undetermined []string            `json:"undetermined,omitempty"`
}

var (
	strict    = json.JoinOptions(json.RejectUnknownMembers(true), jsontext.AllowDuplicateNames(false), jsontext.AllowInvalidUTF8(false))
	packageRE = regexp.MustCompile(`^windows(-core)?-(x64|arm64|x86)$`)
	monthRE   = regexp.MustCompile(`^2[0-9]{3}-(0[1-9]|1[0-2])$`)
)

// Statements returns the number of statements about one flaw on one kind of installation.
func (f *File) Statements() (n int) {
	for _, s := range f.lines {
		n += len(s.open)
		for _, ids := range s.fixed {
			n += len(ids)
		}
	}
	return n
}

// Affected returns the flaws for which the file calls some machine affected: those with a
// repaired build, and those that a machine without an update since their day has. One can
// stand there more than once.
func (f *File) Affected() (out []cve.ID) {
	for _, s := range f.lines {
		for _, ids := range s.fixed {
			out = append(out, ids...)
		}
		for id := range s.more.day {
			out = append(out, id)
		}
	}
	return out
}

// Parse reads the unpacked text of a rows file about Windows. One bad line
// makes the whole file unusable: it has at most three lines, and a file without
// one of them would make a machine look better than it is.
func Parse(raw []byte) (*File, error) {
	if len(raw) > maxRawBytes {
		return nil, fmt.Errorf("the file has %d bytes, more than %d", len(raw), maxRawBytes)
	}
	if len(raw) == 0 || raw[len(raw)-1] != '\n' {
		return nil, errors.New("the file is empty or cut off")
	}
	lines := bytes.Split(raw[:len(raw)-1], []byte("\n"))
	if len(lines) < 2 {
		return nil, errors.New("the file has no line about Windows")
	}
	var h header
	if err := json.Unmarshal(lines[0], &h, strict); err != nil {
		return nil, fmt.Errorf("line 1: %w", err)
	}
	f, err := h.file()
	if err != nil {
		return nil, fmt.Errorf("line 1: %w", err)
	}
	last := ""
	for i, text := range lines[1:] {
		if err := f.read(text, &last); err != nil {
			return nil, fmt.Errorf("line %d: %w", i+2, err)
		}
	}
	return f, nil
}

func (h *header) file() (*File, error) {
	if h.Kind != string(model.BundleRows) || h.SchemaVersion != formatVersion || h.Ecosystem != string(model.EcosystemWindows) {
		return nil, fmt.Errorf("not a file about Windows in format %s", formatVersion)
	}
	r, ok := find(&model.OSFact{ID: h.Distro, VersionID: h.Release})
	if !ok {
		return nil, fmt.Errorf("%.40q %.40q is no release that Provaset knows", h.Distro, h.Release)
	}
	b, err := ParseBuild(h.Line + ".0")
	if err != nil {
		return nil, err
	}
	if b.Line != [3]int{10, 0, r.build} {
		return nil, fmt.Errorf("%s has the build line 10.0.%d and not %s", r.name, r.build, h.Line)
	}
	if h.FeedTime.IsZero() || h.URL == "" || h.Feed == "" {
		return nil, errors.New("the feed, its time or its address is missing")
	}
	f := &File{Distro: h.Distro, Release: h.Release, Feed: h.Feed, URL: h.URL, Licence: h.Licence, FeedTime: h.FeedTime, line: b.Line, lines: map[string]*statement{}}
	for build, month := range h.Months {
		m, err := ParseBuild(build)
		if err != nil {
			return nil, err
		}
		if m.Line != f.line || !monthRE.MatchString(month) {
			return nil, fmt.Errorf("the month %.20q of build %s is not usable", month, m)
		}
		f.months = append(f.months, monthly{m.Update, month})
	}
	slices.SortFunc(f.months, func(a, b monthly) int { return a.update - b.update })
	for i := 1; i < len(f.months); i++ {
		if f.months[i].month < f.months[i-1].month {
			return nil, fmt.Errorf("the months go backwards at build %d", f.months[i].update)
		}
	}
	if f.history, err = newHistory(h.Updates, h.Hotpatches); err != nil {
		return nil, err
	}
	if f.days, err = f.newDays(h.Days); err != nil {
		return nil, err
	}
	return f, nil
}

func (f *File) read(text []byte, last *string) error {
	if len(text) > maxLineBytes {
		return fmt.Errorf("the line has %d bytes, more than %d", len(text), maxLineBytes)
	}
	var p packageLine
	if err := json.Unmarshal(text, &p, strict); err != nil {
		return err
	}
	if !packageRE.MatchString(p.Package) || p.Package <= *last {
		return fmt.Errorf("%.40q is no kind of installation, or the lines are not in order", p.Package)
	}
	*last = p.Package
	s := &statement{fixed: map[int][]cve.ID{}}
	seen := map[cve.ID]bool{}
	add := func(ids []string) ([]cve.ID, error) {
		out := make([]cve.ID, 0, len(ids))
		for _, id := range ids {
			c, ok := cve.ParseCVE("CVE-" + id)
			if !ok || seen[c] {
				return nil, fmt.Errorf("the id %.40q is not usable or stands twice", id)
			}
			seen[c] = true
			out = append(out, c)
		}
		return out, nil
	}
	for build, ids := range p.Fixed {
		b, err := ParseBuild(build)
		if err != nil {
			return err
		}
		if b.Line != f.line {
			return fmt.Errorf("the build %s is not of the line of the file", b)
		}
		if s.fixed[b.Update], err = add(ids); err != nil {
			return err
		}
	}
	var err error
	if s.open, err = add(p.Undetermined); err != nil {
		return err
	}
	if len(seen) == 0 {
		return errors.New("the line says nothing")
	}
	if s.more, err = f.extra(&p, s); err != nil {
		return err
	}
	f.lines[p.Package] = s
	return nil
}
