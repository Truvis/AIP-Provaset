// Package makers decides which flaws a system, a program or a library has, from what its
// maker says about versions (docs/PLATFORMS.md section 2.4). It is for everything that is
// no package of a distribution (package rows) and not Windows itself (package windows):
// firewalls, hypervisors, the products of Microsoft, and programs that their maker ships.
//
// A file has one of three forms:
//
//   - One system: a single line with all statements.
//   - Many programs or libraries: a line for each, found by its name.
//   - One program whose branches its maker repairs side by side: a line for each branch.
//
// The answers are those of the reference in Python, judge() in
// provaforge/cvelist/devices.py and in provaforge/microsoft/products.py. The vectors in
// testdata hold the two against each other.
package makers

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

	"provaset/internal/blocks"
	"provaset/internal/cve"
	"provaset/internal/model"
	"provaset/internal/scheme"
)

const (
	// FormatVersion is the format of a rows file about something else than packages.
	FormatVersion = "1.3"
	// schemeKB compares no versions: a branch has the list of its updates, by KB number.
	schemeKB     = "kb"
	maxLineBytes = 4 << 20
	maxRawBytes  = 64 << 20
)

// Header is the first line of a file.
type Header struct {
	Kind          string            `json:"kind"`
	SchemaVersion string            `json:"schema_version"`
	Distro        string            `json:"distro"`
	Release       string            `json:"release"`
	Ecosystem     model.Ecosystem   `json:"ecosystem"`
	PackageKind   model.PackageKind `json:"package_kind"`
	Scheme        string            `json:"scheme"`
	// Name is set when the file is about one program and its lines are branches.
	Name          string           `json:"name,omitempty"`
	Feed          string           `json:"feed"`
	FeedTime      time.Time        `json:"feed_time"`
	URL           string           `json:"url"`
	Licence       string           `json:"licence"`
	CompletedFrom []string         `json:"completed_from,omitempty"`
	More          []jsontext.Value `json:"more,omitempty"` // for a person: the further sources
}

// Skipped is a line that is not used. Its program is "not checked".
type Skipped struct {
	Line   int
	Name   string
	Reason string
}

// File is a checked file. The lines are packed until somebody asks for one.
type File struct {
	Header
	// Statements is the number of statements about one flaw.
	Statements int
	Skipped    []Skipped

	names []string // of the programs or libraries. Of a system or of one program its own
	open  []string // the names with a range without an end: the maker knows a flaw and names no repair
	lines blocks.Blocks
}

// limits is a span of versions with the flaws it is about. Which of its members a
// statement uses depends on the statement.
type limits struct {
	Introduced string   `json:"introduced,omitempty"`
	Fixed      string   `json:"fixed,omitempty"`
	From       string   `json:"from,omitempty"`
	Below      string   `json:"below,omitempty"`
	Patch      string   `json:"patch,omitempty"`
	Where      string   `json:"where,omitempty"`
	IDs        []string `json:"ids"`
}

// line is one line of a file about systems, programs or libraries, or one branch.
type line struct {
	Package string `json:"package"`
	Name    string `json:"name,omitempty"`
	Scheme  string `json:"scheme,omitempty"`

	Ranges      []limits            `json:"ranges,omitempty"`
	Listed      map[string][]string `json:"listed,omitempty"`
	Repaired    []limits            `json:"repaired,omitempty"`
	Unknown     []limits            `json:"unknown,omitempty"`
	ElseUnknown []string            `json:"else_unknown,omitempty"`

	Line    string              `json:"line,omitempty"`
	From    string              `json:"from,omitempty"`
	Updates []string            `json:"updates,omitempty"`
	Fixed   map[string][]string `json:"fixed,omitempty"`
	Since   map[string][]string `json:"since,omitempty"`
	Unfixed []string            `json:"unfixed,omitempty"`
	Step    []string            `json:"step,omitempty"`
	Only    map[string][]string `json:"only,omitempty"`

	Undetermined []string `json:"undetermined,omitempty"`
	Unless       []limits `json:"unless,omitempty"`
}

var (
	strict    = json.JoinOptions(json.RejectUnknownMembers(true), jsontext.AllowDuplicateNames(false), jsontext.AllowInvalidUTF8(false))
	distroRE  = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,31}$`)
	packageRE = regexp.MustCompile(`^[A-Za-z0-9@][A-Za-z0-9._@:/+-]{0,199}$`)
	branchRE  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/+ -]{0,99}$`)
	prefixRE  = regexp.MustCompile(`^[0-9]{1,6}(\.[0-9]{1,6}){1,3}$`)
	kbRE      = regexp.MustCompile(`^[0-9]{6,7}$`)
	systemsRE = regexp.MustCompile(`^(windows|linux|macos)( (linux|macos))?$`)
)

// MaxSkipped is how many lines of a file may be bad before the file as a whole is.
const MaxSkipped = 100

// Parse reads and checks the unpacked text of a file. In one about a single system or
// program a bad line makes the whole file unusable: without it something would look
// better than it is. In one about many programs it costs the program that it names.
func Parse(raw []byte) (*File, error) {
	if len(raw) > maxRawBytes {
		return nil, fmt.Errorf("the file has %d bytes, more than %d", len(raw), maxRawBytes)
	}
	if len(raw) == 0 || raw[len(raw)-1] != '\n' {
		return nil, errors.New("the last line does not end with a line feed")
	}
	head, rest, _ := bytes.Cut(raw, []byte{'\n'})
	f := &File{}
	if err := json.Unmarshal(head, &f.Header, strict); err != nil {
		return nil, fmt.Errorf("header: %w", err)
	}
	if err := f.Header.check(); err != nil {
		return nil, fmt.Errorf("header: %w", err)
	}
	p := &parser{f: f, w: blocks.NewWriter(), seen: map[string]bool{}}
	for number := 2; len(rest) > 0; number++ {
		var text []byte
		text, rest, _ = bytes.Cut(rest, []byte{'\n'})
		if err := p.line(number, text); err != nil {
			return nil, err
		}
	}
	if len(f.names) == 0 && f.Name == "" || p.lines == 0 {
		if len(f.Skipped) > 0 {
			return nil, fmt.Errorf("no line is usable, the first problem: line %d: %s", f.Skipped[0].Line, f.Skipped[0].Reason)
		}
		return nil, errors.New("the file has no line")
	}
	if f.Name != "" {
		f.names = []string{f.Distro}
		if err := p.branches(); err != nil {
			return nil, err
		}
	}
	f.lines = p.w.Close()
	return f, nil
}

// NamesOpen reports whether the file has a flaw of a system, a program or a library for
// which no repair is out. Where it has none it is silent about them, and a report says so.
func (f *File) NamesOpen(name string) bool {
	if f.Ecosystem == model.EcosystemDevice || f.Name != "" {
		return len(f.open) > 0
	}
	return slices.Contains(f.open, name)
}

func (h *Header) check() error {
	_, known := scheme.Get(h.Scheme)
	switch {
	case h.Kind != string(model.BundleRows) || h.SchemaVersion != FormatVersion:
		return fmt.Errorf("not a rows file in format %s", FormatVersion)
	case !slices.Contains([]model.Ecosystem{model.EcosystemDevice, model.EcosystemProgram, model.EcosystemLib}, h.Ecosystem):
		return fmt.Errorf("the ecosystem %.40q is none of those that a maker writes about", h.Ecosystem)
	case h.Release != model.ReleaseAll || h.PackageKind != model.PackageBinary || !distroRE.MatchString(h.Distro):
		return errors.New("distro, release or package_kind is not usable")
	case !known && (h.Scheme != schemeKB || h.Name == ""):
		return fmt.Errorf("the version scheme %.40q is not known to this engine", h.Scheme)
	case h.Name != "" && h.Ecosystem != model.EcosystemProgram:
		return errors.New("only a file about one program has a name")
	case h.FeedTime.IsZero() || h.URL == "" || h.Feed == "":
		return errors.New("the feed, its time or its address is missing")
	}
	return nil
}

type parser struct {
	f     *File
	w     *blocks.Writer
	last  string
	lines int
	seen  map[string]bool // versions that were tested
	all   []*line         // of a file about one program
}

// line reads one line and puts it into the blocks. The error is for the file as a whole.
func (p *parser) line(number int, text []byte) error {
	f := p.f
	many := f.Ecosystem != model.EcosystemDevice && f.Name == ""
	l, n, err := p.read(text)
	name := ""
	if l != nil && (packageRE.MatchString(l.Package) || f.Name != "" && branchRE.MatchString(l.Package)) {
		name = l.Package
	}
	if many && name != "" {
		// The order is a property of the file. When it is broken, or a program comes
		// twice, nobody can say which line is the right one.
		if name <= p.last {
			return fmt.Errorf("line %d: %s stands after %s: lines are in ascending order and are not repeated", number, name, p.last)
		}
		p.last = name
	}
	if err != nil {
		if !many {
			return fmt.Errorf("line %d: %w", number, err)
		}
		f.Skipped = append(f.Skipped, Skipped{number, name, clip(err.Error())})
		if len(f.Skipped) > MaxSkipped {
			return fmt.Errorf("more than %d lines are bad, the first problem: line %d: %s", MaxSkipped, f.Skipped[0].Line, f.Skipped[0].Reason)
		}
		return nil
	}
	p.lines++
	f.Statements += n
	if slices.ContainsFunc(l.Ranges, func(r limits) bool { return r.Fixed == "" }) && !slices.Contains(f.open, name) {
		f.open = append(f.open, name)
	}
	switch {
	case f.Name != "":
		p.all = append(p.all, l)
		p.w.Add("", text) // a version belongs to a branch, and that takes all lines
	case !many && (p.lines > 1 || name != f.Distro):
		return fmt.Errorf("line %d: a file about a system has one line, and it is about %s", number, f.Distro)
	default:
		p.w.Add(name, text)
		f.names = append(f.names, name)
	}
	return nil
}

func decode(text []byte) (*line, error) {
	l := &line{}
	if err := json.Unmarshal(text, l, strict); err != nil {
		return nil, err
	}
	return l, nil
}

// read decodes and checks one line and counts its statements. With an error the line is
// returned when it could be decoded.
func (p *parser) read(text []byte) (l *line, statements int, err error) {
	if len(text) > maxLineBytes {
		return nil, 0, fmt.Errorf("the line has %d bytes, more than %d", len(text), maxLineBytes)
	}
	if l, err = decode(text); err != nil {
		var loose struct {
			Package string         `json:"package"`
			Rest    jsontext.Value `json:",inline"`
		}
		if json.Unmarshal(text, &loose, jsontext.AllowDuplicateNames(true)) == nil {
			return &line{Package: loose.Package}, 0, err
		}
		return nil, 0, err
	}
	if p.f.Name != "" {
		statements, err = p.branch(l)
	} else {
		statements, err = p.program(l)
	}
	if err == nil && statements == 0 {
		err = errors.New("the line makes no statement")
	}
	return l, statements, err
}

func (l *line) scheme(h *Header) (*scheme.Scheme, error) {
	name := h.Scheme
	if l.Scheme != "" {
		name = l.Scheme
	}
	s, ok := scheme.Get(name)
	if !ok {
		return nil, fmt.Errorf("the version scheme %.40q is not known to this engine", name)
	}
	return s, nil
}

// program checks a line about one system, program or library.
func (p *parser) program(l *line) (n int, err error) {
	if !packageRE.MatchString(l.Package) {
		return 0, fmt.Errorf("%.60q is no name", l.Package)
	}
	if l.Line+l.From != "" || l.Updates != nil || l.Fixed != nil || l.Since != nil || l.Unfixed != nil || l.Step != nil || l.Only != nil {
		return 0, errors.New("the line has a member that belongs to the branch of a program")
	}
	s, err := l.scheme(&p.f.Header)
	if err != nil {
		return 0, err
	}
	named := map[cve.ID]bool{}
	for _, part := range []struct {
		name  string
		items []limits
		both  func(limits) (from, to string, ok bool)
	}{
		{"ranges", l.Ranges, func(x limits) (string, string, bool) { return x.Introduced, x.Fixed, x.From+x.Below == "" }},
		{"repaired", l.Repaired, func(x limits) (string, string, bool) { return x.From, x.Below, x.Introduced+x.Fixed == "" }},
		{"unknown", l.Unknown, func(x limits) (string, string, bool) { return x.From, "", x.Introduced+x.Fixed+x.Below == "" }},
	} {
		for _, x := range part.items {
			from, to, ok := part.both(x)
			if !ok || from == "" || x.Patch+x.Where != "" {
				return 0, fmt.Errorf("%s: an item has the wrong members", part.name)
			}
			if err := p.span(s, from, to); err != nil {
				return 0, fmt.Errorf("%s: %w", part.name, err)
			}
			if x.IDs == nil {
				return 0, fmt.Errorf("%s: an item has no ids", part.name)
			}
			if err := collect(x.IDs, named); err != nil {
				return 0, fmt.Errorf("%s: %w", part.name, err)
			}
			n += len(x.IDs)
		}
	}
	for version, ids := range l.Listed {
		if err := p.version(s, version); err != nil {
			return 0, fmt.Errorf("listed: %w", err)
		}
		if err := collect(ids, named); err != nil {
			return 0, fmt.Errorf("listed: %w", err)
		}
		n += len(ids)
	}
	if err := collect(l.ElseUnknown, named); err != nil {
		return 0, fmt.Errorf("else_unknown: %w", err)
	}
	open := map[cve.ID]bool{}
	if err := collect(l.Undetermined, open); err != nil {
		return 0, fmt.Errorf("undetermined: %w", err)
	}
	for id := range open {
		if named[id] {
			return 0, fmt.Errorf("%s stands under undetermined and has another statement", id)
		}
	}
	return n + len(l.Undetermined), p.unless(l, s, named)
}

// unless checks the patches of a line. They speak about flaws that the line names.
func (p *parser) unless(l *line, s *scheme.Scheme, named map[cve.ID]bool) error {
	for _, x := range l.Unless {
		if x.IDs == nil || x.Patch == "" || len(x.Patch) > 200 || len(x.Where) > 200 || x.Introduced+x.Fixed != "" {
			return errors.New("unless: an item has the wrong members")
		}
		if s == nil && x.From+x.Below != "" {
			return errors.New("unless: a branch by KB numbers has no versions")
		}
		for _, v := range []string{x.From, x.Below} {
			if v != "" {
				if err := p.version(s, v); err != nil {
					return fmt.Errorf("unless: %w", err)
				}
			}
		}
		about := map[cve.ID]bool{}
		if err := collect(x.IDs, about); err != nil {
			return fmt.Errorf("unless: %w", err)
		}
		for id := range about {
			if !named[id] {
				return fmt.Errorf("unless: the line says nothing else about %s", id)
			}
		}
	}
	return nil
}

// branch checks a line about one branch of the program of the header.
func (p *parser) branch(l *line) (n int, err error) {
	if !branchRE.MatchString(l.Package) {
		return 0, fmt.Errorf("%.60q is no name", l.Package)
	}
	if l.Scheme != "" || l.Ranges != nil || l.Listed != nil || l.Repaired != nil || l.Unknown != nil || l.ElseUnknown != nil {
		return 0, errors.New("the line has a member that a branch does not have")
	}
	var s *scheme.Scheme
	valid := func(text string) error {
		if !slices.Contains(l.Updates, text) {
			return fmt.Errorf("KB%.20s is no update of the branch", text)
		}
		return nil
	}
	if p.f.Scheme == schemeKB {
		for i, kb := range l.Updates {
			if !kbRE.MatchString(kb) || slices.Contains(l.Updates[:i], kb) {
				return 0, fmt.Errorf("%.20q is no KB number, or it stands twice", kb)
			}
		}
		if l.Updates == nil || l.Line+l.From != "" {
			return 0, errors.New("a branch by KB numbers has updates, and no line or from")
		}
	} else {
		if s, err = l.scheme(&p.f.Header); err != nil {
			return 0, err
		}
		if (l.Line == "") == (l.From == "") || l.Updates != nil || l.Line != "" && !prefixRE.MatchString(l.Line) {
			return 0, errors.New("a branch has either a line or a first version")
		}
		if l.From != "" {
			if err := p.version(s, l.From); err != nil {
				return 0, err
			}
		}
		valid = func(text string) error { return p.version(s, text) }
	}
	named := map[cve.ID]bool{}
	take := func(what string, ids []string) error {
		before := len(named)
		if err := collect(ids, named); err != nil {
			return fmt.Errorf("%s: %w", what, err)
		}
		if len(named) != before+len(ids) {
			return fmt.Errorf("%s: a flaw has two statements", what)
		}
		n += len(ids)
		return nil
	}
	for what, said := range map[string]map[string][]string{"fixed": l.Fixed, "since": l.Since} {
		for version, ids := range said {
			if err := valid(version); err != nil {
				return 0, fmt.Errorf("%s: %w", what, err)
			}
			if err := take(what, ids); err != nil {
				return 0, err
			}
		}
	}
	if err := errors.Join(take("unfixed", l.Unfixed), take("undetermined", l.Undetermined)); err != nil {
		return 0, err
	}
	about := map[cve.ID]bool{}
	if err := collect(l.Step, about); err != nil {
		return 0, fmt.Errorf("step: %w", err)
	}
	for systems, ids := range l.Only {
		if !systemsRE.MatchString(systems) {
			return 0, fmt.Errorf("only: %.40q names no operating systems", systems)
		}
		if err := collect(ids, about); err != nil {
			return 0, fmt.Errorf("only: %w", err)
		}
	}
	for id := range about {
		if !named[id] {
			return 0, fmt.Errorf("the line has step or only for %s and says nothing else about it", id)
		}
	}
	return n, p.unless(l, s, named)
}

// branches checks what only all lines of a program together show: the first versions
// go up, and no line of versions begins like another one. A whole version may stand
// behind the branch that it belongs to, and counts for this one version then.
func (p *parser) branches() error {
	last := scheme.Key{}
	for i, l := range p.all {
		if (l.From != "") != (p.all[0].From != "") {
			return errors.New("some branches have a first version and others do not")
		}
		if l.From != "" {
			s, _ := l.scheme(&p.f.Header)
			k, _ := s.Parse(l.From)
			if order, ok := scheme.Compare(last, k); i > 0 && (!ok || order >= 0) {
				return fmt.Errorf("the branch %s does not begin behind the one before it", l.Package)
			}
			last = k
		}
		for _, other := range p.all[:i] {
			inside := strings.HasPrefix(l.Line+".", other.Line+".") && l.Line != other.Line && strings.Count(l.Line, ".") == 3
			if l.Package == other.Package || l.Line != "" && !inside && (strings.HasPrefix(l.Line+".", other.Line+".") || strings.HasPrefix(other.Line+".", l.Line+".")) {
				return fmt.Errorf("the branches %s and %s hold the same versions", other.Package, l.Package)
			}
		}
	}
	return nil
}

// version makes sure that the engine reads a version of a file. One that does not parse
// fails here and not on a device.
func (p *parser) version(s *scheme.Scheme, text string) error {
	key := s.Name + " " + text
	if p.seen[key] {
		return nil
	}
	if _, ok := s.Parse(text); !ok {
		return fmt.Errorf("%.60q is no version of the scheme %s", text, s.Name)
	}
	p.seen[key] = true
	return nil
}

// span checks the two ends of a statement. The second one can be missing.
func (p *parser) span(s *scheme.Scheme, from, to string) error {
	if err := p.version(s, from); err != nil || to == "" {
		return err
	}
	if err := p.version(s, to); err != nil {
		return err
	}
	a, _ := s.Parse(from)
	b, _ := s.Parse(to)
	if order, ok := scheme.Compare(a, b); !ok || order >= 0 {
		return fmt.Errorf("%s does not lie below %s", from, to)
	}
	return nil
}

// collect reads a list of ids in ascending order and adds them to a set.
func collect(ids []string, into map[cve.ID]bool) error {
	if ids != nil && len(ids) == 0 {
		return errors.New("an empty list of ids")
	}
	for i, text := range ids {
		id, err := cve.Parse([]byte(text))
		if err != nil {
			return fmt.Errorf("%.40q: %w", text, err)
		}
		if i > 0 && text <= ids[i-1] {
			return fmt.Errorf("%s stands after %s: ids are in ascending order and are not repeated", text, ids[i-1])
		}
		into[id] = true
	}
	return nil
}

func clip(s string) string {
	if len(s) > 300 {
		return s[:300] + "..."
	}
	return s
}

// Order compares two versions of a system, a program or a library. ok is false when they have
// no order, or when the file says nothing about the name.
func (f *File) Order(name, a, b string) (order int, ok bool) {
	s, known := scheme.Get(f.Scheme)
	if f.Name == "" {
		l := f.about(name)
		if l == nil {
			return 0, false
		}
		s, _ = l.scheme(&f.Header)
	}
	if !known && s == nil {
		return 0, false
	}
	x, ok1 := s.Parse(a)
	y, ok2 := s.Parse(b)
	if !ok1 || !ok2 {
		return 0, false
	}
	return scheme.Compare(x, y)
}

// Names returns the programs or libraries that a file is about, in ascending order. For
// one about a system or a single program that is its own name.
func (f *File) Names() []string { return f.names }

// about returns the line about a program, a library or a system.
func (f *File) about(name string) *line {
	i, ok := f.lines.Find(name)
	if !ok {
		return nil
	}
	var out *line
	blocks.Each(f.lines.Open(i), func(n, text []byte) {
		if string(n) == name {
			out = reread(text)
		}
	})
	return out
}

// all returns every line of a file about the branches of one program.
func (f *File) all() (out []*line) {
	for i := range f.lines.Len() {
		blocks.Each(f.lines.Open(i), func(_, text []byte) { out = append(out, reread(text)) })
	}
	return out
}

// Naming returns the programs, libraries or systems about which the file has a statement on
// one flaw. It opens every block and reads no line, so a caller keeps the answer.
func (f *File) Naming(id cve.ID) (names []string) {
	text := []byte(`"` + strings.TrimPrefix(id.String(), "CVE-") + `"`)
	for i := range f.lines.Len() {
		block := f.lines.Open(i)
		if !bytes.Contains(block, text) {
			continue
		}
		if f.Name != "" {
			return []string{f.Distro} // its lines are the branches of one program
		}
		blocks.Each(block, func(name, line []byte) {
			if bytes.Contains(line, text) {
				names = append(names, string(name))
			}
		})
	}
	return names
}

// Affected returns the flaws for which the file calls some version affected. One can stand
// there more than once.
func (f *File) Affected() (out []cve.ID) {
	add := func(ids []string) {
		for _, text := range ids {
			if id, err := cve.Parse([]byte(text)); err == nil {
				out = append(out, id)
			}
		}
	}
	for _, l := range f.all() {
		for _, x := range l.Ranges {
			add(x.IDs)
		}
		for _, said := range []map[string][]string{l.Listed, l.Fixed} {
			for _, ids := range said {
				add(ids)
			}
		}
		add(l.Unfixed)
	}
	return out
}

func reread(text []byte) *line {
	l, err := decode(text)
	if err != nil {
		panic("makers: a line that was checked cannot be read again: " + err.Error())
	}
	return l
}
