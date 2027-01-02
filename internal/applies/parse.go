// Package applies says for each flaw whether it applies on one machine (docs/SPEC.md
// section 5.6).
//
// The content brings one signed file for each release, applies/<distro>-<release>.jsonl.gz:
// the conditions, each written once, and the flaws that take them. Package collect asks the
// machine, and Judge puts both together.
//
// Two rules hold everywhere. "Protected" and "Not in use" are said only when the fact was
// read on this machine and the condition is proven. And no answer closes a flaw, hides it,
// lowers its rating or changes its verdict.
//
// It imports model, cve and kernels and nothing else from provaset.
package applies

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"iter"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"provaset/internal/cve"
	"provaset/internal/model"
)

// FormatVersion is the schema_version of the file. FormatBuilds is that of a file that says more:
// which builds of a kernel were read, for which versions code has carried an answer or somebody has
// taken it back, what a flaw takes in one version and not in another, and the settings of a server
// beside sshd. Engines before 0.7.0 do not know the second one, so an index with it asks for that
// engine.
const (
	FormatVersion = "1.0"
	FormatBuilds  = "1.1"
)

const (
	maxConditions = 20_000
	maxText       = 120
	maxShort      = 60
	maxQuote      = 300
	maxTakes      = 12
	maxLine       = 1 << 20
)

// Shapes of conditions.
const (
	ShapeKernelSetting = "kernel-setting"
	ShapeKernelPart    = "kernel-part"
	ShapeKernelModule  = "kernel-module"
	ShapePackagePart   = "package-part"
	ShapeBuildPart     = "build-part"
	ShapeServiceUsed   = "service-used"
	ShapeServerSetting = "server-setting"
	ShapeLibraryUsed   = "library-used"
	ShapeMount         = "mount"
	ShapeDevice        = "device"
	ShapeAccounts      = "accounts"
	ShapeBoot          = "boot"
	ShapePerson        = model.ShapePerson
	// ShapeNotReadYet stands for what nobody has found out about a flaw. Like a person it has
	// no fact, and its answer is "Not checked".
	ShapeNotReadYet = model.ShapeNotSorted
)

// shapes says which facts a condition of a shape can ask.
var shapes = map[string][]string{
	ShapeKernelSetting: {FactSysctl, FactLSM, FactFileMode, FactRights},
	ShapeKernelPart:    {FactKernelConfig, FactKernelPart},
	ShapeKernelModule:  {FactKmod, FactKernelService, FactKernelPart},
	ShapePackagePart:   {FactPackages},
	ShapeBuildPart:     {FactBuild},
	ShapeServiceUsed:   {FactApplets, FactKernelService, FactNetSetup, FactBPFPrograms},
	ShapeServerSetting: {FactInstances, FactSettings},
	ShapeLibraryUsed:   {FactLibraryUsers},
	ShapeMount:         {FactMounts, FactDiskOptions, FactSettings},
	ShapeDevice:        {FactDevices, FactKmod, FactKernelPart, FactNetSetup, FactVirt},
	ShapeAccounts:      {FactAccounts, FactRights},
	ShapeBoot:          {FactBoot},
	ShapePerson:        nil,
	ShapeNotReadYet:    nil,
}

// Words that a condition can give when it is proven and not there.
const (
	WordProtected = "protected"
	WordNotInUse  = "not_in_use"
	WordOnlyIf    = "only_if"
)

// Condition is one line of the file: what flaws take, and how a machine is asked.
type Condition struct {
	ID    string `json:"condition"`
	Shape string `json:"shape"`
	// Fact is the request. Absent for the shapes person and not-read-yet.
	Fact *Ask `json:"fact"`
	// Open are the values that let a flaw in and Shut those that shut it out. A value in
	// neither list counts as "could not be read".
	Open []string `json:"open"`
	Shut []string `json:"shut"`
	// Loose are the values that shut it out at the moment alone: somebody who is not the
	// administrator can change them, such as with a device that is plugged in. The condition is
	// not there then, and never proven.
	Loose []string `json:"loose"`
	Asks  string   `json:"asks"`
	// Shown is what was read, with {value} in it.
	Shown  string `json:"shown"`
	True   string `json:"true"`
	False  string `json:"false"`
	Unread string `json:"unread"`
	// Short is the reason behind the answer when the condition is not there: "Not built into
	// this kernel". Without it the reading stands there.
	Short string `json:"short"`
	Word  string `json:"word"`
	Keep  string `json:"keep"`
	// ShutBy is the step that shuts it: "kernel.unprivileged_userns_clone=0".
	ShutBy string `json:"shut_by"`
	// Doors are those of real tests (docs/REAL_TESTS.md): whoever got through one of them has
	// shown that the condition is there. The condition is a door by its own name too.
	Doors    []string          `json:"doors"`
	Defaults map[string]string `json:"defaults"`
	Sources  []Source          `json:"sources"`
	ReadBy   []string          `json:"read_by"`
	// CheckedBy is empty when nobody but the reader has looked.
	CheckedBy []string `json:"checked_by"`
	Proven    *Proof   `json:"proven"`
	// ApprovedBy is a person, null for nobody.
	ApprovedBy *string `json:"approved_by"`
}

// Source is a page or a file with the words that a condition rests on.
type Source struct {
	URL    string `json:"url"`
	Says   string `json:"says"`
	Seen   string `json:"seen"`
	SHA256 string `json:"sha256"`
}

// Proof says how somebody has shown that the condition shuts the flaws out.
type Proof struct {
	How    string   `json:"how"` // lab, code
	Where  string   `json:"where"`
	On     string   `json:"on"`
	States []string `json:"states"`
}

// Flaws is a line that says what some flaws of a package take.
type Flaws struct {
	Package string `json:"package"`
	// Versions are the source versions for which this was read. Another one gets the answer of
	// a flaw that nobody has read.
	Versions []string `json:"versions"`
	// Carried are those of them that no reader has looked at: code has shown that nothing around
	// the flaws changed. Not are versions for which somebody has taken the line back.
	Carried []string `json:"carried"`
	Not     []string `json:"not"`
	IDs     []string `json:"ids"`
	// All are the conditions that have to be there. In an entry with several names one of
	// them is enough.
	All       Takes    `json:"all"`
	ReadBy    []string `json:"read_by"`
	CheckedBy []string `json:"checked_by"`
	// Needs says what somebody needs to use the flaws, and Note is for those who keep the file.
	Needs string `json:"needs"`
	Note  string `json:"note"`
}

// Takes are the conditions of a flaw. In the file an entry is a name or a list of names.
type Takes [][]string

// UnmarshalJSONFrom reads both forms.
func (t *Takes) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	var raw []jsontext.Value
	if err := json.UnmarshalDecode(dec, &raw); err != nil {
		return err
	}
	*t = make(Takes, 0, len(raw))
	for _, v := range raw {
		var one string
		var many []string
		if v.Kind() == '"' {
			if err := json.Unmarshal(v, &one); err != nil {
				return err
			}
			many = []string{one}
		} else if err := json.Unmarshal(v, &many); err != nil {
			return err
		} else if len(many) < 2 {
			return errors.New("a list inside of \"all\" needs two names")
		}
		*t = append(*t, many)
	}
	return nil
}

// Build is one build of a kernel that was read, or that answers were carried to. What was read
// holds for its source and its settings. Debian builds three kernels from one source under one
// version, and everybody can build another one.
type Build struct {
	Package string `json:"package"`
	Version string `json:"version"`
	// Source is the digest of the package with the source.
	Source string `json:"source"`
	// Settings are the digests of the settings that were read, by the kind of the kernel: the end
	// of the name of its package. The collector makes the same digest (collect.SettingsDigest).
	Settings map[string]string `json:"settings"`
	// Shown are the earlier builds from which answers were carried to this one. It is for the
	// pipeline alone.
	Shown map[string]string `json:"shown"`
	// RulesOf is an earlier build that has the same build rules.
	RulesOf string `json:"rules_of"`
}

// File is the file of one release. It is read-only.
type File struct {
	Distro, Release string
	Architectures   []string
	Conditions      map[string]*Condition
	builds          map[string]map[string]Build // package, version
	lines           []Flaws
	byID            map[string]map[cve.ID][]int32 // package, flaw, its lines: one for every version that takes something else
	more            bool                          // it says something that only a file of the form FormatBuilds may say
}

type header struct {
	Kind          model.BundleKind `json:"kind"`
	SchemaVersion string           `json:"schema_version"`
	Distro        string           `json:"distro"`
	Release       string           `json:"release"`
	// Architectures are the processors whose builds were read, as the packages name them.
	Architectures []string  `json:"architectures"`
	Feed          string    `json:"feed"`
	FeedTime      time.Time `json:"feed_time"`
	URL           string    `json:"url"`
	Licence       string    `json:"licence"`
	Conditions    int       `json:"conditions"`
	Builds        []Build   `json:"builds"`
}

var (
	strict = json.JoinOptions(json.RejectUnknownMembers(true), jsontext.AllowDuplicateNames(false), jsontext.AllowInvalidUTF8(false))
	idRE   = regexp.MustCompile(`^[a-z0-9-]{3,60}$`)
	roleRE = regexp.MustCompile(`^[a-z0-9][a-z0-9 .,_-]{0,59}$`)
	sumRE  = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// Parse reads the unpacked file and holds it against its entry in the index. One bad line
// makes the file a bad one: a condition that is gone would change the answer of many flaws.
func Parse(entry model.Bundle, raw []byte) (*File, error) {
	if len(raw) == 0 || raw[len(raw)-1] != '\n' {
		return nil, errors.New("the last line does not end with a line feed")
	}
	head, rest, _ := bytes.Cut(raw, []byte{'\n'})
	var h header
	if err := json.Unmarshal(head, &h, strict); err != nil {
		return nil, fmt.Errorf("header: %w", err)
	}
	switch {
	case h.Kind != model.BundleApplies || h.SchemaVersion != FormatVersion && h.SchemaVersion != FormatBuilds:
		return nil, fmt.Errorf("header: kind %q of version %q is not known here", clip(string(h.Kind)), clip(h.SchemaVersion))
	case h.Distro != entry.Distro || h.Release != entry.Release:
		return nil, errors.New("header: distro or release is not that of the index")
	case h.Feed != entry.Feed || h.URL != entry.URL || h.Licence != entry.Licence || !h.FeedTime.Equal(entry.FeedTime):
		return nil, errors.New("header: feed, feed_time, url or licence is not that of the index")
	case len(h.Architectures) == 0 || slices.ContainsFunc(h.Architectures, func(a string) bool { return !roleRE.MatchString(a) || anyArch(a) }):
		return nil, errors.New("header: architectures has to name the processors whose builds were read")
	case h.Conditions < 1 || h.Conditions > maxConditions:
		return nil, fmt.Errorf("header: %d conditions", h.Conditions)
	}
	if n := bytes.Count(rest, []byte{'\n'}); n != entry.Records || n <= h.Conditions {
		return nil, fmt.Errorf("the file has %d lines after the header, the index says %d and %d of them are conditions", n, entry.Records, h.Conditions)
	}
	f := &File{Distro: h.Distro, Release: h.Release, Architectures: h.Architectures, Conditions: make(map[string]*Condition, h.Conditions), byID: map[string]map[cve.ID][]int32{}}
	if err := f.setBuilds(h.Builds); err != nil {
		return nil, fmt.Errorf("header: %w", err)
	}
	used, last := map[string]bool{}, ""
	for number := 2; len(rest) > 0; number++ {
		var text []byte
		text, rest, _ = bytes.Cut(rest, []byte{'\n'})
		if len(text) > maxLine {
			return nil, fmt.Errorf("line %d is longer than 1 MB", number)
		}
		var err error
		if len(f.Conditions) < h.Conditions {
			err = f.condition(text, &last)
		} else {
			err = f.flaws(text, used)
		}
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", number, err)
		}
	}
	for id := range f.Conditions {
		if !used[id] {
			return nil, fmt.Errorf("no flaw takes the condition %s", id)
		}
	}
	if f.more && h.SchemaVersion == FormatVersion {
		return nil, fmt.Errorf("header: version %s has no builds, no carried or not, one line for a flaw, and the settings of no server but sshd. That is version %s", FormatVersion, FormatBuilds)
	}
	return f, nil
}

func (f *File) setBuilds(builds []Build) error {
	f.builds, f.more = map[string]map[string]Build{}, builds != nil
	for _, b := range builds {
		sums := slices.AppendSeq(slices.Collect(maps.Values(b.Settings)), maps.Values(b.Shown))
		if b.Source != "" {
			sums = append(sums, b.Source)
		}
		_, twice := f.builds[b.Package][b.Version]
		switch {
		case b.Package == "" || b.Version == "":
			return errors.New("a build without a package or a version")
		case twice:
			return fmt.Errorf("the build %s of %s stands twice", clip(b.Version), clip(b.Package))
		case slices.ContainsFunc(sums, func(s string) bool { return !sumRE.MatchString(s) }):
			return fmt.Errorf("the build %s has a digest that is none", clip(b.Version))
		}
		if f.builds[b.Package] == nil {
			f.builds[b.Package] = map[string]Build{}
		}
		f.builds[b.Package][b.Version] = b
	}
	return nil
}

// Rules says whether a build of a kernel has the build rules of a tree: the tree was read from
// the same source, or both belong to builds of which one after the other was compared. asked is
// false when the file does not know the builds of this kernel.
func (f *File) Rules(pkg, version, tree string) (shown, asked bool) {
	if f == nil || len(f.builds[pkg]) == 0 {
		return false, false
	}
	upstream := func(v string) string { v, _, _ = strings.Cut(v, "-"); return v }
	seen, rest := map[string]bool{version: true}, []string{version}
	for len(rest) > 0 {
		at := rest[0]
		if rest = rest[1:]; tree != "" && upstream(at) == tree {
			return true, true
		}
		for v, b := range f.builds[pkg] {
			other := ""
			switch at {
			case v:
				other = b.RulesOf
			case b.RulesOf:
				other = v
			}
			if other != "" && !seen[other] {
				seen[other] = true
				rest = append(rest, other)
			}
		}
	}
	return false, true
}

func (f *File) condition(text []byte, last *string) error {
	c := &Condition{}
	if err := json.Unmarshal(text, c, strict); err != nil {
		return err
	}
	if err := c.Check(); err != nil {
		return fmt.Errorf("%s: %w", clip(c.ID), err)
	}
	if c.ID <= *last {
		return fmt.Errorf("%s does not stand in its order", c.ID)
	}
	*last = c.ID
	f.Conditions[c.ID] = c
	f.more = f.more || c.Fact != nil && c.Fact.ofServers()
	return nil
}

// Check holds a condition against the rules of the file.
func (c *Condition) Check() error {
	if !idRE.MatchString(c.ID) {
		return errors.New("not an id of a condition")
	}
	facts, known := shapes[c.Shape]
	if !known {
		return fmt.Errorf("the shape %q is not known", clip(c.Shape))
	}
	for name, s := range map[string]string{"asks": c.Asks, "true": c.True, "false": c.False, "unread": c.Unread} {
		if err := plain(s, maxText); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	for name, s := range map[string]string{"shown": c.Shown, "keep": c.Keep, "shut_by": c.ShutBy} {
		if s != "" {
			if err := plain(s, maxText); err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
		}
	}
	if c.Short != "" {
		if err := plain(c.Short, maxShort); err != nil {
			return fmt.Errorf("short: %w", err)
		}
	}
	if !slices.Contains([]string{WordProtected, WordNotInUse, WordOnlyIf}, c.Word) {
		return fmt.Errorf("word %q", clip(c.Word))
	}
	if len(c.Doors) > 10 || c.Fact == nil && len(c.Doors) > 0 || slices.ContainsFunc(c.Doors, func(d string) bool { return !idRE.MatchString(d) }) {
		return errors.New("doors are at most ten names of doors, for a condition that a machine can show")
	}
	if len(c.Sources) == 0 {
		return errors.New("it names no source")
	}
	for _, s := range c.Sources {
		if !strings.HasPrefix(s.URL, "https://") || len(s.URL) > 500 {
			return errors.New("a source without an address")
		}
		if err := plain(s.Says, maxQuote); err != nil {
			return fmt.Errorf("source: %w", err)
		}
		if s.Seen != "" {
			if _, err := time.Parse(time.DateOnly, s.Seen); err != nil {
				return errors.New("source: seen is not a day")
			}
		}
	}
	if err := readers(c.ReadBy, c.CheckedBy); err != nil {
		return err
	}
	if c.ApprovedBy != nil && strings.TrimSpace(*c.ApprovedBy) == "" {
		return errors.New("approved_by is empty")
	}
	if len(facts) == 0 {
		switch {
		case c.Fact != nil || len(c.Open)+len(c.Shut)+len(c.Loose) > 0 || c.Shown != "" || c.Keep != "":
			return fmt.Errorf("the shape %s has no fact and no values", c.Shape)
		case c.Word != WordOnlyIf || c.Proven != nil:
			return fmt.Errorf("the shape %s can say \"only if\" alone, and has no proof", c.Shape)
		}
		return nil
	}
	if c.Fact == nil || len(c.Open) == 0 || len(c.Shut)+len(c.Loose) == 0 || c.Shown == "" {
		return fmt.Errorf("the shape %s needs fact, open, shut or loose, and shown", c.Shape)
	}
	if !slices.Contains(facts, c.Fact.Fact) {
		return fmt.Errorf("the shape %s does not ask the fact %s", c.Shape, clip(c.Fact.Fact))
	}
	if err := c.Fact.Check(); err != nil {
		return err
	}
	for _, v := range slices.Concat(c.Open, c.Shut, c.Loose) {
		if err := plain(v, maxText); err != nil {
			return fmt.Errorf("a value: %w", err)
		}
		// What nobody could read stands beside the values, and it may never let or shut anything.
		if c.Fact.ofServers() && (v == AnotherServer || !slices.Contains(ServerValues(c.Fact.Name, c.Fact.Key), v)) {
			return fmt.Errorf("%s of %s never has the value %q", c.Fact.Key, c.Fact.Name, clip(v))
		}
	}
	for i, list := range [][]string{c.Open, c.Shut, c.Loose} {
		for j, other := range [][]string{c.Open, c.Shut, c.Loose} {
			for _, v := range list {
				if i != j && matches(other, v) {
					return fmt.Errorf("the value %q stands in two lists", clip(v))
				}
			}
		}
	}
	if c.Proven != nil && len(c.Shut) == 0 {
		return errors.New("proven: no value shuts it for good")
	}
	if p := c.Proven; p != nil {
		if p.How != "lab" && p.How != "code" {
			return fmt.Errorf("proven: how %q", clip(p.How))
		}
		if _, err := time.Parse(time.DateOnly, p.On); err != nil {
			return errors.New("proven: on is not a day")
		}
		if len(p.States) == 0 {
			return errors.New("proven: it names no state")
		}
		for _, s := range append([]string{p.Where}, p.States...) {
			if err := plain(s, maxQuote); err != nil {
				return fmt.Errorf("proven: %w", err)
			}
		}
	}
	return nil
}

// plain checks a text of one line for people. An em dash never stands in one.
func plain(s string, most int) error {
	switch {
	case s == "" || s != strings.TrimSpace(s):
		return errors.New("a text is empty, or begins or ends with a space")
	case !utf8.ValidString(s) || utf8.RuneCountInString(s) > most:
		return fmt.Errorf("a text is longer than %d characters", most)
	case strings.ContainsRune(s, '\u2014'):
		return errors.New("a text has an em dash")
	case strings.IndexFunc(s, func(r rune) bool { return unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp) }) >= 0:
		return errors.New("a text has a control character")
	}
	return nil
}

func readers(read, checked []string) error {
	if len(read) == 0 {
		return errors.New("nobody has read it")
	}
	for _, s := range slices.Concat(read, checked) {
		if !roleRE.MatchString(s) {
			return fmt.Errorf("%q is not a reader or a checker", clip(s))
		}
	}
	return nil
}

func (f *File) flaws(text []byte, used map[string]bool) error {
	var l Flaws
	if err := json.Unmarshal(text, &l, strict); err != nil {
		return err
	}
	switch {
	case l.Package == "" || len(l.Package) > 200:
		return errors.New("it names no package")
	case len(l.Versions) == 0 || len(l.IDs) == 0:
		return errors.New("it names no version or no flaw")
	case len(l.All) == 0 || len(l.All) > maxTakes:
		return fmt.Errorf("it has %d conditions", len(l.All))
	case len(l.Carried) >= len(l.Versions) || slices.ContainsFunc(l.Carried, func(v string) bool { return !slices.Contains(l.Versions, v) }):
		return errors.New("carried are some of the versions, and never all of them")
	case slices.ContainsFunc(l.Not, func(v string) bool { return slices.Contains(l.Versions, v) }):
		return errors.New("it holds for a version and was taken back for it")
	}
	if err := readers(l.ReadBy, l.CheckedBy); err != nil {
		return err
	}
	for _, s := range []string{l.Needs, l.Note} {
		if s != "" {
			if err := plain(s, maxQuote); err != nil {
				return err
			}
		}
	}
	for _, names := range l.All {
		for _, name := range names {
			c := f.Conditions[name]
			if c == nil {
				return fmt.Errorf("there is no condition %q", clip(name))
			}
			if len(names) > 1 && c.Fact == nil {
				return fmt.Errorf("%s has no fact and cannot be one of several", name)
			}
			used[name] = true
		}
	}
	ids := f.byID[l.Package]
	if ids == nil {
		ids = map[cve.ID][]int32{}
		f.byID[l.Package] = ids
	}
	f.more = f.more || l.Carried != nil || l.Not != nil
	at := int32(len(f.lines))
	for _, s := range l.IDs {
		id, err := cve.Parse([]byte(s))
		if err != nil {
			return fmt.Errorf("%q: %w", clip(s), err)
		}
		// A flaw can take something else in another version. Two lines about the same version would
		// be two answers.
		for _, other := range ids[id] {
			if other == at || slices.ContainsFunc(l.Versions, func(v string) bool { return slices.Contains(f.lines[other].Versions, v) }) {
				return fmt.Errorf("%s stands twice for %s", id, clip(l.Package))
			}
		}
		f.more = f.more || len(ids[id]) > 0
		ids[id] = append(ids[id], at)
	}
	l.IDs = nil // the index has them
	f.lines = append(f.lines, l)
	return nil
}

// Of returns what a flaw of a source package takes in one version: the line that has the
// version, and else the last one, which is the newest. ok is false when nobody has read it.
func (f *File) Of(pkg, id, version string) (l *Flaws, ok bool) {
	for l = range f.linesOf(pkg, id) {
		if slices.Contains(l.Versions, version) {
			return l, true
		}
	}
	return l, l != nil
}

// linesOf are the lines about a flaw of a source package, in the order of the file.
func (f *File) linesOf(pkg, id string) iter.Seq[*Flaws] {
	return func(yield func(*Flaws) bool) {
		c, valid := cve.ParseCVE(id)
		if f == nil || !valid {
			return
		}
		for _, at := range f.byID[pkg][c] {
			if !yield(&f.lines[at]) {
				return
			}
		}
	}
}

// takes are the groups of conditions of a flaw in every version that was read.
func (f *File) takes(pkg, id string) iter.Seq[[]string] {
	return func(yield func([]string) bool) {
		for l := range f.linesOf(pkg, id) {
			for _, names := range l.All {
				if !yield(names) {
					return
				}
			}
		}
	}
}

// SettingsOf are the settings of a server that the conditions of the file ask for, so that
// they can be read together with those of detections.
func (f *File) SettingsOf(server string) (out []string) {
	if f == nil {
		return nil
	}
	for _, c := range f.Conditions {
		if c.Fact != nil && c.Fact.Name == server {
			out = append(out, c.Fact.Settings()...)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// Len is the number of pairs of a flaw and a package.
func (f *File) Len() int {
	n := 0
	if f != nil {
		for _, ids := range f.byID {
			n += len(ids)
		}
	}
	return n
}
