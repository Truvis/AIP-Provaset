package rows

import (
	"bytes"
	"cmp"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"html"
	"io"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"provaset/internal/applies"
	"provaset/internal/kernelparts"
	"provaset/internal/makers"
	"provaset/internal/model"
)

const (
	// maxLineBytes is the longest line of a bundle. The longest real one,
	// the kernel of a release, has 0.3 MB.
	maxLineBytes = 4 << 20
	// MaxBadLines is how many lines of a file may be bad before the file as
	// a whole is. A single line is a mistake about one package. A hundred
	// are a generator that went wrong.
	MaxBadLines = 100

	maxTitleRunes = 200
	maxReferences = 8
	maxURLBytes   = 2048
	maxLicence    = 200
	formatVersion = "1.0"
	// rowsVersion is the format of a rows file that tells which versions a
	// release has published. Files of formatVersion stay valid.
	rowsVersion = "1.1"
	// bothVersion is the format of a rows file with fixes that everybody and
	// subscribers get in different versions.
	bothVersion = "1.2"
	// maxPublished is the most versions of one package. A kernel of Ubuntu has
	// some 200 after four years.
	maxPublished = 5000
)

// What the member published of a rows file says about the lists of its lines.
const (
	publishedAll    = "all"    // every version from the first in the list on
	publishedLatest = "latest" // those that are in the archive now
)

// SkippedLine is one line of a bundle that is not used.
type SkippedLine struct {
	Line int
	// Name is the package or the CVE id the line is about, or "" when the
	// line does not tell.
	Name   string
	Reason string
}

// File is the content of one bundle file. Which fields are filled depends on
// the kind in Entry.
type File struct {
	// Entry is the index entry the file was checked against.
	Entry model.Bundle
	// Skipped lists the lines that are not used.
	Skipped []SkippedLine
	// Rows is the number of statements about one CVE in one package.
	Rows int

	ecosystem    model.Ecosystem
	packageKind  model.PackageKind
	subscription string
	both         bool                      // the format is bothVersion
	published    string                    // publishedAll, publishedLatest or ""
	packages     map[string][]*packageLine // by lineKey, the line without a module first. Nil when the lines are in shelf
	shelf        *shelved                  // the lines of a file that was put on a shelf (need.go). Read both with table.at, File.each and File.about
	meta         map[ID]Meta
	kev          map[ID]KEV
	threats      map[ID][]model.ThreatReport
	publisher    string // of links to threat reports
	attacks      *attackFile
	notes        map[ID]*note
	other        *other // of a file that is not about packages (makers.go)
	kernel       *kernelparts.Map
	applies      *applies.File
}

// packageLine is what one feed says about one package, or about the package
// in one module stream.
type packageLine struct {
	name   string
	module string
	// binary is true for a line about a binary package in a file whose other
	// lines are about source packages. A feed may name only the binary
	// packages that have a flaw and never say what they were built from.
	binary bool
	// published are the versions that the release has published, as far as the
	// feed names them. See package origin.
	published []string
	groups    []group
	// subscribers has the version from which on a build for subscribers has the fix of
	// a CVE that everybody gets in another version. fixed says that one.
	subscribers map[ID]string
	all         []ID // every id of the line, sorted and without duplicates

	// byID is made when somebody asks for a single CVE (groupsOf).
	once sync.Once
	byID map[ID][]*group
}

type groupKind uint8

const (
	groupFixed groupKind = iota
	groupSubscription
	groupUnfixed
	groupNotAffected
	groupUndetermined // the feed names the package and gives no answer
	groupRange
)

// lineKey is where a line stands in File.packages. A binary package and a
// source package can have the same name.
func lineKey(name string, binary bool) string {
	if binary {
		return "binary:" + name
	}
	return name
}

// group is a list of CVEs that share one statement.
type group struct {
	kind       groupKind
	introduced string // groupRange
	fixed      string // groupFixed, groupSubscription, groupRange or ""
	ids        []ID
}

// Meta is what the CVE record says about one CVE.
type Meta struct {
	Title      string
	Severity   model.Severity
	References []model.Reference
}

// KEV is one entry of the catalogue of known exploited vulnerabilities.
type KEV struct {
	Added      string // YYYY-MM-DD
	Due        string // YYYY-MM-DD or ""
	Ransomware bool
}

// Parse reads the unpacked bytes of a bundle. An error means that the file as
// a whole is not usable (SPEC section 7.1, rule 2). Lines that are bad on
// their own are in File.Skipped.
func Parse(entry model.Bundle, raw []byte) (*File, error) {
	f := &File{Entry: entry}
	switch entry.Kind {
	case model.BundleSignals:
		if err := f.parseSignals(raw); err != nil {
			return nil, err
		}
		return f, nil
	case model.BundleKernel:
		var err error
		if f.kernel, err = kernelparts.Parse(entry, raw); err != nil {
			return nil, err
		}
		return f, nil
	case model.BundleApplies:
		var err error
		if f.applies, err = applies.Parse(entry, raw); err != nil {
			return nil, err
		}
		return f, nil
	case model.BundleIntel:
		if err := f.parseIntel(raw); err != nil {
			return nil, err
		}
		return f, nil
	case model.BundleRows, model.BundleMeta, model.BundleAttacks:
	default:
		return nil, fmt.Errorf("unknown kind %q", entry.Kind)
	}
	if len(raw) == 0 || raw[len(raw)-1] != '\n' {
		return nil, errors.New("the last line does not end with a line feed")
	}
	head, rest, _ := bytes.Cut(raw, []byte{'\n'})
	if format, ecosystem := peek(head); entry.Kind == model.BundleRows && format == makers.FormatVersion {
		if err := f.parseOther(ecosystem, raw); err != nil {
			return nil, err
		}
		return f, nil
	}
	parseHeader := f.parseHeader
	if entry.Kind == model.BundleAttacks {
		parseHeader = f.parseAttackHeader
	}
	if err := parseHeader(head); err != nil {
		return nil, fmt.Errorf("header: %w", err)
	}
	lines := bytes.Count(rest, []byte{'\n'})
	if lines != entry.Records {
		return nil, fmt.Errorf("the file has %d lines after the header, the index says %d", lines, entry.Records)
	}
	var err error
	switch entry.Kind {
	case model.BundleRows:
		err = f.parseRows(rest)
	case model.BundleAttacks:
		err = f.parseAttacks(rest)
	default:
		err = f.parseMeta(rest)
	}
	if err != nil {
		return nil, err
	}
	if len(f.packages) == 0 && len(f.meta) == 0 && f.attacks.empty() {
		return nil, fmt.Errorf("no line is usable, the first problem: %s", f.firstProblem())
	}
	return f, nil
}

func (f *File) firstProblem() string {
	if len(f.Skipped) == 0 {
		return "there are none"
	}
	return fmt.Sprintf("line %d: %s", f.Skipped[0].Line, f.Skipped[0].Reason)
}

// skip records a bad line. The error is for the file as a whole.
func (f *File) skip(line int, name string, reason error) error {
	f.Skipped = append(f.Skipped, SkippedLine{Line: line, Name: name, Reason: clip(reason.Error(), 300)})
	if len(f.Skipped) > MaxBadLines {
		return fmt.Errorf("more than %d lines are bad, the first problem: %s", MaxBadLines, f.firstProblem())
	}
	return nil
}

// header is the first line of a rows or meta file, and the frame of the
// signals file and of a file with links to threat reports.
type header struct {
	Kind          model.BundleKind  `json:"kind"`
	SchemaVersion string            `json:"schema_version"`
	Distro        string            `json:"distro"`
	Release       string            `json:"release"`
	Ecosystem     model.Ecosystem   `json:"ecosystem"`
	PackageKind   model.PackageKind `json:"package_kind"`
	Year          string            `json:"year"`
	Feed          string            `json:"feed"`
	FeedTime      time.Time         `json:"feed_time"`
	URL           string            `json:"url"`
	Licence       string            `json:"licence"`
	Subscription  *string           `json:"subscription"`
	Published     *string           `json:"published"`
}

var strict = json.JoinOptions(json.RejectUnknownMembers(true), jsontext.AllowDuplicateNames(false), jsontext.AllowInvalidUTF8(false))

func (f *File) parseHeader(line []byte) error {
	var h header
	if err := json.Unmarshal(line, &h, strict); err != nil {
		return err
	}
	if err := f.checkHeader(h); err != nil {
		return err
	}
	if f.Entry.Kind == model.BundleMeta {
		if h.Distro+h.Release+string(h.Ecosystem)+string(h.PackageKind) != "" || h.Subscription != nil || h.Published != nil {
			return errors.New("a meta file has no distro, release, ecosystem, package_kind, subscription or published")
		}
		return nil
	}
	if h.Ecosystem.Manager() == "" {
		return fmt.Errorf("ecosystem %q is not deb, rpm or apk", clip(string(h.Ecosystem), 40))
	}
	if h.PackageKind != model.PackageSource && h.PackageKind != model.PackageBinary {
		return fmt.Errorf("package_kind %q is not source or binary", clip(string(h.PackageKind), 40))
	}
	if h.Subscription != nil {
		if !oneLine(*h.Subscription) || len(*h.Subscription) > 64 {
			return errors.New("subscription is not a short text on one line")
		}
		f.subscription = *h.Subscription
	}
	if h.Published != nil {
		if h.SchemaVersion == formatVersion || *h.Published != publishedAll && *h.Published != publishedLatest {
			return fmt.Errorf("published is all or latest, in a file of version %s or %s", rowsVersion, bothVersion)
		}
		f.published = *h.Published
	}
	f.ecosystem, f.packageKind, f.both = h.Ecosystem, h.PackageKind, h.SchemaVersion == bothVersion
	return nil
}

// checkHeader compares what a file says about itself with the index. A file
// under a wrong name, or data that is older than the index says, is found
// here.
func (f *File) checkHeader(h header) error {
	e := f.Entry
	version := formatVersion
	if e.Kind == model.BundleRows && (h.SchemaVersion == rowsVersion || h.SchemaVersion == bothVersion || f.other != nil) {
		version = h.SchemaVersion
	}
	for _, c := range []struct{ name, got, want string }{
		{"kind", string(h.Kind), string(e.Kind)},
		{"schema_version", h.SchemaVersion, version},
		{"distro", h.Distro, e.Distro},
		{"release", h.Release, e.Release},
		{"year", h.Year, e.Year},
		{"feed", h.Feed, e.Feed},
		{"url", h.URL, e.URL},
		{"licence", h.Licence, e.Licence},
	} {
		if c.got != c.want {
			return fmt.Errorf("%s is %q in the file and %q in the index", c.name, clip(c.got, 100), clip(c.want, 100))
		}
	}
	if !h.FeedTime.Equal(e.FeedTime) {
		return fmt.Errorf("feed_time is %s in the file and %s in the index", h.FeedTime.UTC().Format(time.RFC3339), e.FeedTime.UTC().Format(time.RFC3339))
	}
	return nil
}

// eachLine calls fn for every line with its number in the file. The first
// line of data is line 2.
func eachLine(data []byte, fn func(number int, line []byte) error) error {
	for number := 2; len(data) > 0; number++ {
		line, rest, _ := bytes.Cut(data, []byte{'\n'})
		if err := fn(number, line); err != nil {
			return err
		}
		data = rest
	}
	return nil
}

func (f *File) parseRows(data []byte) error {
	f.packages = make(map[string][]*packageLine, f.Entry.Records)
	p := lineParser{scheme: f.ecosystem.Scheme(), checked: map[string]error{}, ids: make([]ID, 0, len(data)/16)}
	var last *packageLine
	return eachLine(data, func(number int, line []byte) error {
		var pl *packageLine
		var err error
		if len(line) > maxLineBytes {
			pl, err = &packageLine{name: nameIn(line)}, errors.New("the line is longer than 4 MB")
			if !validPackage(pl.name) {
				pl.name = ""
			}
		} else {
			if pl, err = p.parse(line); err == nil {
				err = f.fits(pl)
			}
		}
		if pl.name != "" {
			// The order is a property of the file. When it is broken, or a
			// package comes twice, nobody can say which line is the right
			// one.
			if last != nil && cmp.Or(strings.Compare(pl.name, last.name), strings.Compare(pl.module, last.module), compareBool(pl.binary, last.binary)) <= 0 {
				return fmt.Errorf("line %d: %s comes after %s: lines are in ascending order and a package is not repeated",
					number, describe(pl), describe(last))
			}
			last = pl
		}
		if err != nil {
			return f.skip(number, pl.name, err)
		}
		key := lineKey(pl.name, pl.binary)
		f.packages[key] = append(f.packages[key], pl)
		for _, g := range pl.groups {
			f.Rows += len(g.ids)
		}
		return nil
	})
}

// fits reports what a line says that the header of its file does not allow.
func (f *File) fits(pl *packageLine) error {
	switch {
	case pl.binary && f.packageKind != model.PackageSource:
		return errors.New("package_kind stands in the header, and the line repeats it")
	case f.published == "" && pl.published != nil:
		return errors.New("published needs published in the header")
	case pl.subscribers != nil && (f.subscription == "" || !f.both):
		return fmt.Errorf("subscribers needs a subscription in the header, in a file of version %s", bothVersion)
	case f.subscription == "" && slices.ContainsFunc(pl.groups, func(g group) bool { return g.kind == groupSubscription }):
		return errors.New("fixed_subscription needs a subscription in the header")
	}
	return nil
}

// compareBool puts false before true.
func compareBool(a, b bool) int {
	switch {
	case a == b:
		return 0
	case b:
		return -1
	}
	return 1
}

func describe(l *packageLine) string {
	name := l.name
	if l.binary {
		name = "the binary package " + name
	}
	if l.module != "" {
		name += " (" + l.module + ")"
	}
	return name
}

// lineParser reads package lines. It keeps the results of the boundary tests,
// because one version stands in many lines.
type lineParser struct {
	scheme  string
	checked map[string]error
	trusted bool // the line was checked before: its versions are not tested again
	dec     *jsontext.Decoder
	ids     []ID // memory for the ids of many lines
}

// parse reads one package line. With an error it still returns the package
// name when the line told it, so that the report can name the package.
func (p *lineParser) parse(line []byte) (*packageLine, error) {
	out := &packageLine{}
	buf := bytes.NewBuffer(line)
	if p.dec == nil {
		p.dec = jsontext.NewDecoder(buf)
	} else {
		p.dec.Reset(buf)
	}
	err := p.object(out)
	if err == nil {
		err = p.end()
	}
	if err == nil {
		err = p.complete(out)
	}
	if err != nil && out.name == "" {
		out.name = nameIn(line)
	}
	if err != nil && !validPackage(out.name) {
		out.name = ""
	}
	if err != nil && !validModule(out.module) {
		out.module = ""
	}
	return out, err
}

// nameIn looks for the package name in a line that could not be read to the
// point where it stands.
func nameIn(line []byte) string {
	var v struct {
		Package string         `json:"package"`
		Rest    jsontext.Value `json:",inline"`
	}
	if json.Unmarshal(line, &v, jsontext.AllowDuplicateNames(true), jsontext.AllowInvalidUTF8(true)) == nil {
		return v.Package
	}
	_, after, ok := bytes.Cut(line, []byte(`"package":"`))
	if !ok {
		return ""
	}
	name, _, ok := bytes.Cut(after, []byte{'"'})
	if !ok || len(name) > 128 {
		return ""
	}
	return string(name)
}

func (p *lineParser) object(out *packageLine) error {
	return p.members(func(key string) error {
		switch key {
		case "package":
			s, err := p.str()
			if err != nil {
				return err
			}
			if !validPackage(s) {
				return fmt.Errorf("package %q is not a package name", clip(s, 60))
			}
			out.name = s
		case "module":
			s, err := p.str()
			if err != nil {
				return err
			}
			if !validModule(s) {
				return fmt.Errorf("module %q is not of the form name:stream", clip(s, 60))
			}
			out.module = s
		case "package_kind":
			s, err := p.str()
			if err != nil {
				return err
			}
			if s != string(model.PackageBinary) {
				return fmt.Errorf("package_kind %q of a line is not binary", clip(s, 40))
			}
			out.binary = true
		case "fixed":
			return p.byVersion(out, groupFixed)
		case "fixed_subscription":
			return p.byVersion(out, groupSubscription)
		case "subscribers":
			return p.forSubscribers(out)
		case "unfixed":
			return p.list(out, group{kind: groupUnfixed})
		case "not_affected":
			return p.list(out, group{kind: groupNotAffected})
		case "undetermined":
			return p.list(out, group{kind: groupUndetermined})
		case "ranges":
			return p.ranges(out)
		case "published":
			return p.versions(&out.published)
		default:
			return fmt.Errorf("unknown key %q", clip(key, 60))
		}
		return nil
	})
}

// members calls fn for every member of the object that comes next. The
// decoder refuses a repeated name.
func (p *lineParser) members(fn func(key string) error) error {
	if k := p.dec.PeekKind(); k != '{' {
		return p.unexpected("an object")
	}
	if _, err := p.dec.ReadToken(); err != nil {
		return err
	}
	for p.dec.PeekKind() != '}' {
		t, err := p.dec.ReadToken()
		if err != nil {
			return err
		}
		if err := fn(t.String()); err != nil {
			return err
		}
	}
	_, err := p.dec.ReadToken()
	return err
}

func (p *lineParser) items(fn func() error) error {
	if k := p.dec.PeekKind(); k != '[' {
		return p.unexpected("a list")
	}
	if _, err := p.dec.ReadToken(); err != nil {
		return err
	}
	for p.dec.PeekKind() != ']' {
		if err := fn(); err != nil {
			return err
		}
	}
	_, err := p.dec.ReadToken()
	return err
}

// unexpected is the error for a value of another type. A syntax error goes
// first: PeekKind says nothing about it.
func (p *lineParser) unexpected(want string) error {
	if _, err := p.dec.ReadValue(); err != nil {
		return err
	}
	return fmt.Errorf("%s: expected %s", clip(string(p.dec.StackPointer()), 100), want)
}

func (p *lineParser) str() (string, error) {
	if p.dec.PeekKind() != '"' {
		return "", p.unexpected("a text")
	}
	t, err := p.dec.ReadToken()
	if err != nil {
		return "", err
	}
	return t.String(), nil
}

func (p *lineParser) end() error {
	if _, err := p.dec.ReadToken(); err == nil {
		return errors.New("something follows the JSON object")
	} else if !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}

func (p *lineParser) byVersion(out *packageLine, kind groupKind) error {
	n := len(out.groups)
	err := p.members(func(version string) error {
		if err := p.version(version); err != nil {
			return err
		}
		return p.list(out, group{kind: kind, fixed: version})
	})
	if err == nil && len(out.groups) == n {
		err = errors.New("an empty object where fixed versions are expected")
	}
	return err
}

// forSubscribers reads the versions that brought a fix to subscribers which everybody
// gets in another one.
func (p *lineParser) forSubscribers(out *packageLine) error {
	out.subscribers = map[ID]string{}
	return p.members(func(version string) error {
		if err := p.version(version); err != nil {
			return err
		}
		ids, err := p.idList()
		for _, id := range ids {
			if _, twice := out.subscribers[id]; twice {
				return fmt.Errorf("%s stands twice in subscribers", id)
			}
			out.subscribers[id] = version
		}
		return err
	})
}

// versions reads a list of versions in ascending byte order. It must not be
// empty.
func (p *lineParser) versions(out *[]string) error {
	err := p.items(func() error {
		v, err := p.str()
		if err != nil {
			return err
		}
		if err := p.version(v); err != nil {
			return err
		}
		if n := len(*out); n > 0 && (*out)[n-1] >= v {
			return fmt.Errorf("%s stands after %s: versions are in ascending order and are not repeated", clip(v, 60), clip((*out)[n-1], 60))
		} else if n >= maxPublished {
			return fmt.Errorf("more than %d versions", maxPublished)
		}
		*out = append(*out, v)
		return nil
	})
	if err == nil && len(*out) == 0 {
		err = errors.New("an empty list of versions")
	}
	return err
}

func (p *lineParser) ranges(out *packageLine) error {
	n := len(out.groups)
	err := p.items(func() error {
		g := group{kind: groupRange}
		var ids bool
		err := p.members(func(key string) error {
			switch key {
			case "introduced", "fixed":
				s, err := p.str()
				if err != nil {
					return err
				}
				if err := p.version(s); err != nil {
					return err
				}
				if key == "fixed" {
					g.fixed = s
				} else {
					g.introduced = s
				}
			case "ids":
				list, err := p.idList()
				if err != nil {
					return err
				}
				g.ids, ids = list, true
			default:
				return fmt.Errorf("unknown key %q in a range", clip(key, 60))
			}
			return nil
		})
		if err != nil {
			return err
		}
		if g.introduced == "" || !ids {
			return errors.New("a range needs introduced and ids")
		}
		if g.fixed != "" {
			if lower, err := less(p.scheme, g.introduced, g.fixed); err != nil {
				return err
			} else if !lower {
				return fmt.Errorf("a range starts at %s, which is not below its end %s", g.introduced, g.fixed)
			}
		}
		out.groups = append(out.groups, g)
		return nil
	})
	if err == nil && len(out.groups) == n {
		err = errors.New("an empty list of ranges")
	}
	return err
}

func (p *lineParser) list(out *packageLine, g group) error {
	ids, err := p.idList()
	if err != nil {
		return err
	}
	g.ids = ids
	out.groups = append(out.groups, g)
	return nil
}

// idList reads a list of CVE ids in ascending byte order. It must not be
// empty.
func (p *lineParser) idList() ([]ID, error) {
	start := len(p.ids)
	var last [17]byte
	n := 0
	err := p.items(func() error {
		v, err := p.dec.ReadValue()
		if err != nil {
			return err
		}
		if len(v) < 2 || v[0] != '"' {
			return errID
		}
		text := v[1 : len(v)-1]
		id, err := parseID(text)
		if err != nil {
			return fmt.Errorf("%q: %w", clip(string(text), 40), err)
		}
		if bytes.Compare(last[:n], text) >= 0 {
			return fmt.Errorf("%s stands after %s: ids are in ascending order and are not repeated", text, last[:n])
		}
		n = copy(last[:], text)
		p.ids = append(p.ids, id)
		return nil
	})
	if err != nil {
		p.ids = p.ids[:start]
		return nil, err
	}
	if len(p.ids) == start {
		return nil, errors.New("an empty list of ids")
	}
	return p.ids[start:len(p.ids):len(p.ids)], nil
}

// complete checks what can only be seen when the whole line was read.
func (p *lineParser) complete(out *packageLine) error {
	switch {
	case out.name == "":
		return errors.New("the line has no package")
	case len(out.groups) == 0:
		return errors.New("the line makes no statement")
	case out.module != "" && p.scheme != model.SchemeRPM:
		return errors.New("only rpm packages have a module")
	}
	n := 0
	for _, g := range out.groups {
		n += len(g.ids)
	}
	all := make([]ID, 0, n)
	for _, g := range out.groups {
		if g.kind == groupRange {
			all = append(all, g.ids...)
		}
	}
	// One CVE may have several ranges. Any other statement about it would
	// contradict them, or repeat itself.
	slices.Sort(all)
	all = slices.Compact(all)
	for _, g := range out.groups {
		if g.kind != groupRange {
			all = append(all, g.ids...)
		}
	}
	slices.Sort(all)
	for i := 1; i < len(all); i++ {
		if all[i] == all[i-1] {
			return fmt.Errorf("%s stands twice in the line", all[i])
		}
	}
	out.all = all
	n = 0
	for _, g := range out.groups {
		if g.kind == groupFixed && out.subscribers != nil {
			for _, id := range g.ids {
				if _, has := out.subscribers[id]; has {
					n++
				}
			}
		}
	}
	if n != len(out.subscribers) || out.subscribers != nil && n == 0 {
		return errors.New("subscribers names a CVE without a fix for everybody, or none")
	}
	return nil
}

// version checks the form of a version and runs its boundary tests.
func (p *lineParser) version(v string) error {
	if p.trusted {
		return nil
	}
	err, done := p.checked[v]
	if done {
		return err
	}
	if !validVersion(v) {
		err = fmt.Errorf("version %q has characters that no version has, or is too long", clip(v, 60))
	} else {
		err = checkVersion(p.scheme, v)
	}
	p.checked[v] = err
	return err
}

// metaLine is one line of a meta file.
type metaLine struct {
	ID         *string           `json:"id"`
	Title      *string           `json:"title"`
	Severity   *model.Level      `json:"severity"`
	CVSSv3     *float64          `json:"cvss_v3"`
	Vector     *string           `json:"vector"`
	References []model.Reference `json:"references"`
}

func (f *File) parseMeta(data []byte) error {
	f.meta = make(map[ID]Meta, f.Entry.Records)
	last := ""
	return eachLine(data, func(number int, line []byte) error {
		if len(line) > maxLineBytes {
			return f.skip(number, "", errors.New("the line is longer than 4 MB"))
		}
		var m metaLine
		err := json.Unmarshal(line, &m, strict)
		name, id := "", ID(0)
		if m.ID != nil {
			if parsed, perr := parseID([]byte(*m.ID)); perr == nil {
				name, id = parsed.String(), parsed
				if *m.ID <= last {
					return fmt.Errorf("line %d: %s comes after CVE-%s: lines are in ascending order and an id is not repeated", number, name, last)
				}
				last = *m.ID
			} else if err == nil {
				err = fmt.Errorf("id %q: %w", clip(*m.ID, 40), perr)
			}
		}
		var out Meta
		if err == nil {
			out, err = m.check(f.Entry.Year)
		}
		if err != nil {
			return f.skip(number, name, err)
		}
		f.meta[id] = out
		return nil
	})
}

func (m metaLine) check(year string) (Meta, error) {
	var out Meta
	switch {
	case m.ID == nil:
		return out, errors.New("the line has no id")
	case !strings.HasPrefix(*m.ID, year+"-"):
		return out, fmt.Errorf("the id does not belong to the year %s of the file", year)
	case m.Title == nil || !oneLine(*m.Title) || utf8.RuneCountInString(*m.Title) > maxTitleRunes:
		return out, fmt.Errorf("the title is not one line of 1 to %d characters", maxTitleRunes)
	case m.Severity != nil && !m.Severity.Valid():
		return out, fmt.Errorf("severity %q is not a level", clip(string(*m.Severity), 40))
	case m.CVSSv3 != nil && !(*m.CVSSv3 >= 0 && *m.CVSSv3 <= 10):
		return out, errors.New("cvss_v3 is outside 0 to 10")
	case m.Vector != nil && !validVector(*m.Vector):
		return out, errors.New("vector is not a CVSS vector")
	case len(m.References) > maxReferences:
		return out, fmt.Errorf("more than %d references", maxReferences)
	}
	for _, r := range m.References {
		if !validURL(r.URL) {
			return out, errors.New("a reference is not an http or https address")
		}
		if !slices.Contains(referenceKinds, r.Kind) {
			return out, fmt.Errorf("reference kind %q is not known", clip(r.Kind, 40))
		}
	}
	out = Meta{Title: readable(*m.Title), References: m.References, Severity: model.Severity{Label: model.LevelUnknown, CVSSv3: m.CVSSv3}}
	if m.Severity != nil {
		out.Severity.Label = *m.Severity
	}
	if m.Vector != nil {
		out.Severity.Vector = *m.Vector
	}
	return out, nil
}

// readable is a title as a person reads it. Some titles of Red Hat hold signs
// as they stand in HTML, "ctr-&gt;cnr", and many begin with the package and
// then name it again: "openssl: OpenSSL: Denial of service".
func readable(title string) string {
	if plain := html.UnescapeString(title); oneLine(plain) {
		title = plain
	}
	first, rest, _ := strings.Cut(title, ": ")
	if second, _, ok := strings.Cut(rest, ": "); ok && strings.EqualFold(first, second) {
		return rest
	}
	return title
}

var referenceKinds = []string{
	model.RefAdvisory, model.RefCVE, model.RefTracker, model.RefVendor, model.RefPatch, model.RefArticle, model.RefOther,
}

func (f *File) parseSignals(raw []byte) error {
	var doc struct {
		header
		KEV []struct {
			ID         *string `json:"id"`
			Added      *string `json:"added"`
			Due        *string `json:"due"`
			Ransomware *bool   `json:"ransomware"`
		} `json:"kev"`
	}
	if err := json.Unmarshal(raw, &doc, strict); err != nil {
		return err
	}
	if err := f.checkHeader(doc.header); err != nil {
		return err
	}
	if string(doc.Ecosystem)+string(doc.PackageKind) != "" || doc.Subscription != nil || doc.Published != nil {
		return errors.New("signals have no ecosystem, package_kind, subscription or published")
	}
	if len(doc.KEV) != f.Entry.Records {
		return fmt.Errorf("the file has %d kev entries, the index says %d", len(doc.KEV), f.Entry.Records)
	}
	f.kev = make(map[ID]KEV, len(doc.KEV))
	last := ""
	for i, k := range doc.KEV {
		bad := func(what string) error { return fmt.Errorf("kev entry %d: %s", i, what) }
		if k.ID == nil || k.Added == nil || k.Ransomware == nil {
			return bad("id, added and ransomware are needed")
		}
		id, err := parseID([]byte(*k.ID))
		switch {
		case err != nil:
			return bad(err.Error())
		case *k.ID <= last:
			return bad("entries are in ascending order and an id is not repeated")
		case !validDate(*k.Added) || k.Due != nil && !validDate(*k.Due):
			return bad("a date is not of the form YYYY-MM-DD")
		}
		last = *k.ID
		v := KEV{Added: *k.Added, Ransomware: *k.Ransomware}
		if k.Due != nil {
			v.Due = *k.Due
		}
		f.kev[id] = v
	}
	return nil
}

func validDate(s string) bool {
	_, err := time.Parse(time.DateOnly, s)
	return err == nil && len(s) == len(time.DateOnly)
}

// validPackage is the package name rule of schema/detection.schema.json.
func validPackage(s string) bool {
	if s == "" || len(s) > 128 || !alnum(s[0]) {
		return false
	}
	for i := 1; i < len(s); i++ {
		if c := s[i]; !alnum(c) && c != '+' && c != '.' && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

func validModule(s string) bool {
	name, stream, ok := strings.Cut(s, ":")
	return ok && len(name) <= 64 && len(stream) <= 64 && validPackage(name) && validPackage(stream)
}

// validVersion is the version rule of schema/detection.schema.json.
func validVersion(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !alnum(s[i]) && !strings.ContainsRune(".+:~^_-", rune(s[i])) {
			return false
		}
	}
	return true
}

func validVector(s string) bool {
	if len(s) > 256 || !strings.HasPrefix(s, "CVSS:") {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !alnum(s[i]) && !strings.ContainsRune(":./-", rune(s[i])) {
			return false
		}
	}
	return true
}

func validURL(s string) bool {
	rest, ok := strings.CutPrefix(s, "https://")
	if !ok {
		rest, ok = strings.CutPrefix(s, "http://")
	}
	return ok && rest != "" && len(s) <= maxURLBytes && !strings.ContainsFunc(s, func(r rune) bool { return unicode.IsSpace(r) || !unicode.IsPrint(r) })
}

func alnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c >= 'A' && c <= 'Z'
}

// oneLine reports whether text can stand in a report as it is: not empty, no
// control character, no line separator and no character that hides or
// reorders text. Titles come from CVE records, which anybody can write.
func oneLine(s string) bool {
	return strings.TrimSpace(s) != "" && !strings.ContainsFunc(s, func(r rune) bool {
		if r < utf8.RuneSelf {
			return r < ' ' || r == 0x7f
		}
		return r == utf8.RuneError || unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r)
	})
}

// clip shortens text for an error and replaces what is not printable.
func clip(s string, max int) string {
	var b strings.Builder
	for _, r := range s {
		if b.Len() >= max {
			b.WriteString("...")
			break
		}
		if !unicode.IsPrint(r) {
			r = '?'
		}
		b.WriteRune(r)
	}
	return b.String()
}
