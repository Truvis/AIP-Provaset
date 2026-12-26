package rows

import (
	"bytes"
	"cmp"
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"encoding/json/jsontext"

	"provaset/internal/blocks"
	"provaset/internal/makers"
	"provaset/internal/model"
	"provaset/internal/windows"
)

// Files of format 1.3 are about something else than packages of a distribution: Windows
// itself (package windows), and systems, programs and libraries whose maker names versions
// (package makers). They are read and checked in full when the content is loaded, like
// every other file, and then kept packed until a machine of their kind is scanned.

// other is what a File holds in place of packages.
type other struct {
	makers  *makers.File
	windows *blocks.Blocks // the text of the file. Its rules need all of it at once
}

// peek reads the two members of a header that say which reader a file is for. A header
// that cannot be read is left to the reader of packages, which says what is wrong with it.
func peek(line []byte) (format string, ecosystem model.Ecosystem) {
	var h struct {
		SchemaVersion string          `json:"schema_version"`
		Ecosystem     model.Ecosystem `json:"ecosystem"`
		Rest          jsontext.Value  `json:",inline"`
	}
	_ = json.Unmarshal(line, &h)
	return h.SchemaVersion, h.Ecosystem
}

// parseOther reads a file of format 1.3.
func (f *File) parseOther(ecosystem model.Ecosystem, raw []byte) error {
	lines := bytes.Count(raw, []byte{'\n'}) - 1
	if lines != f.Entry.Records {
		return fmt.Errorf("the file has %d lines after the header, the index says %d", lines, f.Entry.Records)
	}
	f.ecosystem, f.other = ecosystem, &other{}
	if ecosystem == model.EcosystemWindows {
		w, err := windows.Parse(raw)
		if err != nil {
			return err
		}
		f.Rows = w.Statements()
		pack := blocks.NewWriter()
		for line := range bytes.Lines(raw) {
			pack.Add("", bytes.TrimSuffix(line, []byte{'\n'}))
		}
		kept := pack.Close()
		f.other.windows = &kept
		return f.checkHeader(header{Kind: model.BundleRows, SchemaVersion: makers.FormatVersion, Distro: w.Distro, Release: w.Release, Feed: w.Feed, FeedTime: w.FeedTime, URL: w.URL, Licence: w.Licence})
	}
	m, err := makers.Parse(raw)
	if err != nil {
		return err
	}
	f.other.makers, f.Rows = m, m.Statements
	for _, s := range m.Skipped {
		f.Skipped = append(f.Skipped, SkippedLine(s))
	}
	return f.checkHeader(header{Kind: model.BundleRows, SchemaVersion: m.SchemaVersion, Distro: m.Distro, Release: m.Release, Feed: m.Feed, FeedTime: m.FeedTime, URL: m.URL, Licence: m.Licence})
}

// Maker is one file about systems, programs or libraries.
type Maker struct {
	*Loaded
	file *makers.File
	back takenBack
}

// others are the files of format 1.3 of a content set.
type others struct {
	windows map[string]*Loaded // by distro and release, "windows-server 2025"
	systems map[string]*Maker  // by the name of the system
	parts   map[string][]*Maker
}

func partKey(kind model.PartKind, name string) string {
	if !kind.Library() {
		return name // a program of its maker is the same one on Windows and on Linux
	}
	return string(kind) + "/" + name
}

// onlyOn returns the kind of the programs that a file speaks about, "" when it speaks about
// both kinds. Two files are made from the CVE List: "programs" leaves out the flaws that a
// program has on other systems than Linux, and "windows-programs" those that it does not
// have on Windows. Both can name one program, Chrome for example, and what one of them says
// is wrong on the machines of the other.
func onlyOn(distro string) model.PartKind {
	switch distro {
	case string(model.PartProgram) + "s":
		return model.PartProgram
	case string(model.PartWindowsProgram) + "s":
		return model.PartWindowsProgram
	}
	return ""
}

func (o *others) put(l *Loaded, back takenBack) {
	if o.windows == nil {
		o.windows, o.systems, o.parts = map[string]*Loaded{}, map[string]*Maker{}, map[string][]*Maker{}
	}
	if l.File.other.windows != nil {
		o.windows[l.File.Entry.Distro+" "+l.File.Entry.Release] = l
		return
	}
	m := &Maker{Loaded: l, file: l.File.other.makers, back: back}
	switch m.file.Ecosystem {
	case model.EcosystemDevice:
		o.systems[m.file.Distro] = m
	case model.EcosystemLib:
		for _, name := range m.file.Names() {
			key := partKey(model.PartKind(m.file.Distro), name)
			o.parts[key] = append(o.parts[key], m)
		}
	default:
		for _, name := range m.file.Names() {
			o.parts[name] = append(o.parts[name], m)
		}
	}
}

// Windows returns the rows about a release of Windows itself, nil when there are none. It
// reads them again, so a caller keeps the result for one machine.
func (d *Data) Windows(os *model.OSFact) (*windows.File, *Loaded) {
	if d == nil || os == nil {
		return nil, nil
	}
	l := d.others.windows[os.ID+" "+os.VersionID]
	if l == nil {
		return nil, nil
	}
	var raw bytes.Buffer
	for i := range l.File.other.windows.Len() {
		blocks.Each(l.File.other.windows.Open(i), func(_, line []byte) {
			raw.Write(line)
			raw.WriteByte('\n')
		})
	}
	f, err := windows.Parse(raw.Bytes())
	if err != nil {
		panic("rows: a file that was checked cannot be read again: " + err.Error())
	}
	return f, l
}

// System returns the rows about a system: a firewall, a hypervisor, macOS.
func (d *Data) System(id string) *Maker {
	if d == nil {
		return nil
	}
	return d.others.systems[id]
}

// IsParts reports whether rows about programs or libraries stand under a name of a
// distribution, as RowOrigin.Row gives it. A file that cannot be used now counts by its
// name: a finding from it is still about a program.
func (d *Data) IsParts(distro string) bool {
	if d == nil {
		return false
	}
	return strings.HasPrefix(distro, "maker-") || slices.Contains(model.PartKinds(), model.PartKind(distro)) || slices.ContainsFunc(d.loaded, func(l Loaded) bool {
		return l.File != nil && l.File.other != nil && l.File.other.makers != nil && l.File.other.makers.Ecosystem == model.EcosystemProgram && l.Entry.Distro == distro
	})
}

// About returns the files that speak about a program or a library on the system of its
// kind. Several can: a list of its maker, and rows from the CVE List.
func (d *Data) About(kind model.PartKind, name string) (files []*Maker) {
	if d == nil {
		return nil
	}
	for _, m := range d.others.parts[partKey(kind, name)] {
		if only := onlyOn(m.file.Distro); only == "" || only == kind {
			files = append(files, m)
		}
	}
	return files
}

// HasParts reports whether there are rows about any program or library of a kind, or a day
// on which a program lost its support. A reader looks only for what somebody can say
// something about.
func (d *Data) HasParts(kind model.PartKind) bool {
	if d == nil {
		return false
	}
	if !kind.Library() && slices.ContainsFunc(d.retired, func(r model.Retired) bool { return r.Kind == model.RetiredProgram }) {
		return true
	}
	return slices.ContainsFunc(d.loaded, func(l Loaded) bool {
		if l.File == nil || l.File.other == nil || l.File.other.makers == nil {
			return false
		}
		m := l.File.other.makers
		only := onlyOn(m.Distro)
		return m.Ecosystem == model.EcosystemLib && kind.Library() && m.Distro == string(kind) || m.Ecosystem == model.EcosystemProgram && !kind.Library() && (only == "" || only == kind)
	})
}

// TakenBack reports whether the index takes back what a file says about one flaw: the CVE
// as a whole, or the row of one release and package.
func (d *Data) TakenBack(e model.Bundle, name string, id ID) bool {
	return d.revoked[id] || d.rowsBack[rowKey{e.Distro, e.Release, name, "", id}]
}

// Judge answers for every flaw that the file names for a system, a program or a library.
// What the index takes back is left out. See makers.File.Judge.
func (m *Maker) Judge(name string, q makers.Question) ([]makers.Said, bool, error) {
	said, known, err := m.file.Judge(name, q)
	if len(m.back.ids)+len(m.back.rows) > 0 {
		e := m.File.Entry
		said = slices.DeleteFunc(said, func(s makers.Said) bool {
			return m.back.ids[s.ID] || m.back.rows[rowKey{e.Distro, e.Release, name, "", s.ID}]
		})
	}
	return said, known, err
}

// Order compares two versions of a program or a library by the scheme of the file. ok is false
// when they have no order.
func (m *Maker) Order(name, a, b string) (order int, ok bool) { return m.file.Order(name, a, b) }

// Caveat says in a sentence that the file is an older copy, "" for a current one.
func (m *Maker) Caveat() string {
	if m.Status == model.BundleCurrent {
		return ""
	}
	return fmt.Sprintf("the version data %s is from %s, because the newer file was refused: %s", m.File.Entry.Path, since(m.File.Entry.FeedTime), m.Reason)
}

// NamesOpen reports whether the file has flaws of a system, a program or a library for
// which no repair is out.
func (m *Maker) NamesOpen(name string) bool { return m.file.NamesOpen(name) }

// MakerFinding writes the answer about one flaw as a finding. name is the system or program in
// the file, title how a person calls it and version the installed one. Evidence,
// confidence and the place are for the caller, who knows how the version was found.
func (d *Data) MakerFinding(m *Maker, name, title, version string, s makers.Said) *model.Finding {
	e, id := m.File.Entry, s.ID.String()
	f := &model.Finding{
		ID: id, Title: id, Kind: model.FindingRows, Tier: model.TierT2, Review: review(e), Package: name, InstalledVersion: version,
		Severity: model.Severity{Label: model.LevelUnknown}, Priority: model.LevelUnknown, Confidence: model.ConfidenceLocal,
		References: []model.Reference{{URL: model.BundleURL(e.URL, id), Kind: model.RefTracker}},
		Origin:     &model.RowOrigin{Digest: fmt.Sprintf("%s %s %s %s", name, s.Answer, s.Fixed, s.Later), Row: &model.Row{Ecosystem: m.file.Ecosystem, Distro: e.Distro, Release: e.Release, Package: name}},
	}
	if e.Batch != nil {
		f.Origin.ApprovedBy = strings.TrimSpace(e.Batch.ApprovedBy)
	}
	if s.Answer == makers.Unknown {
		f.Verdict, f.Basis, f.Notes = model.VerdictVersionUnknown, model.BasisUndetermined, []string{title + ": " + s.Why}
		return f
	}
	// Many makers repair their newest branch only. Then the update leads to that one, and the
	// note says so: "no fix" would be wrong.
	fixed := cmp.Or(s.Fixed, s.Later)
	f.Verdict, f.Basis, f.FixedVersion = model.VerdictExposed, model.BasisUnconditional, fixed
	f.Affected = []model.AffectedPackage{{Source: name, Ecosystem: m.file.Ecosystem, Package: name, InstalledVersion: version, FixedVersion: fixed, NewerBranch: s.Fixed == "" && fixed != ""}}
	f.Unless = s.Unless
	switch {
	case s.Fixed != "":
	case s.Later != "":
		f.Notes = append(f.Notes, "no repaired version is named for this branch of "+title+". The first one of a newer branch is "+s.Later)
	default:
		f.Notes = append(f.Notes, "no source names a repaired version of "+title)
	}
	for _, u := range s.Unless {
		note := fmt.Sprintf("affected, unless the patch %q is in place. It leaves the version as it was, and nobody has looked for it", u.Patch)
		if u.Where != "" {
			note += ". Where to look: " + u.Where
		}
		f.Notes = append(f.Notes, note)
	}
	return f
}

// Retired returns the entry of the table of things without support for a model or for a
// program, when its last day is over at now or was never named.
func (d *Data) Retired(kind model.RetiredKind, value string, now time.Time) (model.Retired, bool) {
	if d == nil || value == "" {
		return model.Retired{}, false
	}
	for _, r := range d.retired {
		if r.Kind == kind && slices.ContainsFunc(r.Matches, func(m string) bool { return strings.EqualFold(m, value) }) {
			return r, r.EndOfSupport == "" || Ended(model.PlatformSupport{EndOfSupport: r.EndOfSupport}, now)
		}
	}
	return model.Retired{}, false
}

// HasRetired reports whether the table of things without support has an entry.
func (d *Data) HasRetired(id string) bool {
	return d != nil && slices.ContainsFunc(d.retired, func(r model.Retired) bool { return r.ID == id })
}

// RetiredFinding is the finding about a model or a program that gets no security fixes any
// more. It names no flaw and says of none that the target has it.
func RetiredFinding(r model.Retired, evidence []model.FactValue) *model.Finding {
	what := r.Name + " gets no security fixes any more"
	if r.EndOfSupport != "" {
		what = r.Name + " has had no security fixes since " + r.EndOfSupport
	}
	f := &model.Finding{
		// The same words for every model, as for every release: an id has one title.
		ID: model.ModelEOLID, Kind: model.FindingPlatform, Title: model.ModelEOLTitle,
		Verdict: model.VerdictExposed, Basis: model.BasisRetired, Confidence: model.ConfidenceLocal,
		Severity: model.Severity{Label: model.LevelHigh}, Priority: model.LevelHigh, Tier: model.TierT2,
		Review: "support dates from the signed content", Evidence: evidence,
		Notes:      []string{what + ". Its maker publishes no repairs any more. Flaws that are found now stay open. Replace it."},
		References: []model.Reference{{URL: r.URL, Kind: model.RefVendor}},
		Origin:     &model.RowOrigin{Row: &model.Row{Distro: r.ID, Release: model.ReleaseAll}},
	}
	if r.Kind == model.RetiredProgram {
		f.ID, f.Title = model.ProgramEOLID+"-"+r.ID, what
		f.Notes[0] = strings.TrimPrefix(f.Notes[0], what+". ")
	}
	f.Notes = append(f.Notes, attackedNote(r.Attacked)...)
	f.Normalize()
	return f
}

// attackedNote says how many attacked flaws name something without support. Nobody has
// judged one of them, so none is named.
func attackedNote(ids []string) []string {
	switch len(ids) {
	case 0:
		return nil
	case 1:
		return []string{"The list of attacked flaws of CISA names it once. Whether this one is open here was not checked."}
	}
	return []string{fmt.Sprintf("The list of attacked flaws of CISA names it %d times. Which of them are open here was not checked.", len(ids))}
}

var errOldIndex = errors.New("a file about something else than packages needs an index of version " + model.IndexSchema14)

// CheckIndex refuses a file in an index whose version does not know its form.
func (f *File) CheckIndex(version string) error {
	if f.other != nil && !(&model.Index{SchemaVersion: version}).HasAtLeast(model.IndexSchema14) {
		return errOldIndex
	}
	return nil
}
