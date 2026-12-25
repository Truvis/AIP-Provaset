// Package advice reads the advisories that a package manager keeps on a machine:
// updateinfo.xml of the repositories of dnf and yum.
//
// Amazon, Oracle and Fedora do not say that their advisories may be used in a
// product. The machine of a customer has its own copy, which its package manager
// uses to answer "dnf updateinfo". Provaset reads that copy on the machine, keeps
// what is about installed packages, and ships nothing (docs/PLATFORMS.md
// section 4.1).
//
// The files are read and dnf is not run. For an account without rights dnf makes a
// directory of its own below /var/tmp, also with --cacheonly, and Provaset writes
// nothing to a machine. The answer is the one of dnf: an advisory applies when a
// package of its list is installed with the same architecture and a lower
// version (lab/families/compare.py).
//
// Every file is hostile. It is read as a stream with limits, and nothing in it
// becomes a path, a command or a text of a report, except for the names of CVEs
// and versions that have the form of one.
package advice

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"

	"provaset/internal/model"
	"provaset/internal/vercmp"
)

// Limits of one file.
const (
	// MaxPacked is the size of a file as it lies on the machine. The largest one of
	// December 2026 has 6 MB.
	MaxPacked = 48 << 20
	// maxRun is how far the reader goes without a new element. The parser holds
	// everything in between in memory.
	maxRun = 8 << 20
	// maxEntries is how many fixes for installed packages are kept.
	maxEntries   = 500_000
	maxPerUpdate = 5_000 // CVEs of one advisory
)

// maxText is what a file may unpack to. The largest one has 32 MB. A variable, so
// that a test can lower it.
var maxText int64 = 192 << 20

// ErrTooLarge marks a file that is larger than the limits.
var ErrTooLarge = errors.New("the list of advisories is larger than the limit")

// Installed says which packages are of interest: the architecture and the module
// stream of an installed package, by its name.
type Installed func(name string) (arch, module string, ok bool)

// List collects the advisories of several files.
type List struct {
	installed Installed
	// fixes has the highest fixed version by package, module and CVE.
	fixes map[key]map[string]string
	n     int
	// Advisories counts those with a CVE, for all packages.
	Advisories int
}

type key struct{ name, module string }

// New returns an empty list.
func New(installed Installed) *List {
	return &List{installed: installed, fixes: map[key]map[string]string{}}
}

var (
	cveRE     = regexp.MustCompile(`\bCVE-[0-9]{4}-(?:[0-9]{4}|[1-9][0-9]{4,11})\b`)
	versionRE = regexp.MustCompile(`^[A-Za-z0-9._+~^]{1,100}$`)
	epochRE   = regexp.MustCompile(`^[0-9]{1,9}$`)
	// moduleBuild is the release of an rpm that was built for a module stream.
	moduleBuild = regexp.MustCompile(`\.module[+_]`)
	streamRE    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+._-]{0,63}$`)
)

// Read adds the advisories of an updateinfo.xml. A file that breaks off or is no
// XML gives an error, and what was read before stays in the list: the caller must
// then say that the answer is not complete.
func (l *List) Read(ctx context.Context, r io.Reader) error {
	counted := &limited{r: r, left: maxText, run: maxRun}
	d := &decoder{xml.NewDecoder(counted), counted, ctx}
	d.CharsetReader = func(charset string, in io.Reader) (io.Reader, error) {
		return nil, fmt.Errorf("the text is in %.20q and not in UTF-8", charset)
	}
	d.Entity = map[string]string{} // a file with entities of its own is an error
	found := false
	for {
		token, err := d.next()
		if err == io.EOF {
			if !found {
				return errors.New("the file is no list of advisories")
			}
			return nil
		}
		if err != nil {
			return counted.reason(err)
		}
		start, ok := token.(xml.StartElement)
		switch {
		case !ok:
		case start.Name.Local == "updates":
			found = true
		case start.Name.Local == "update" && found:
			if err := l.update(d, attr(start, "type")); err != nil {
				return counted.reason(err)
			}
		case !found:
			return errors.New("the file is no list of advisories")
		}
	}
}

// update reads one advisory up to its end.
func (l *List) update(d *decoder, kind string) error {
	// Amazon and Oracle name each CVE in a reference of its own. Fedora names bugs,
	// whose titles begin with the CVE, or writes the CVEs in the text. The words of
	// a security update are only looked at when nothing names a CVE as such.
	var cves, mentioned []string
	add := func(list *[]string, text string) {
		for _, id := range cveRE.FindAllString(text, -1) {
			if len(*list) < maxPerUpdate && !slices.Contains(*list, id) {
				*list = append(*list, id)
			}
		}
	}
	reading := false
	type fix struct {
		key     key
		version string
	}
	var fixes []fix
	module := ""
	depth := 1
	for depth > 0 {
		token, err := d.next()
		if err != nil {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return err
		}
		switch t := token.(type) {
		case xml.EndElement:
			depth--
			reading = false
			if t.Name.Local == "collection" {
				module = ""
			}
		case xml.CharData:
			if reading {
				add(&mentioned, string(t))
			}
		case xml.StartElement:
			depth++
			switch t.Name.Local {
			case "reference":
				if attr(t, "type") == "cve" {
					add(&cves, attr(t, "id"))
				} else {
					add(&mentioned, attr(t, "title"))
				}
			case "title", "description":
				reading = true
			case "module":
				name, stream := attr(t, "name"), attr(t, "stream")
				if streamRE.MatchString(name) && streamRE.MatchString(stream) {
					module = name + ":" + stream
				}
			case "package":
				name := attr(t, "name")
				arch, stream, ok := l.installed(name)
				if !ok || arch != "" && attr(t, "arch") != arch {
					continue
				}
				version, ok := evr(t)
				if !ok || module != "" && module != stream {
					continue
				}
				// Some lists of Oracle name no stream for the builds of a module. dnf
				// takes such a list for every stream, and so does this.
				if module == "" && stream != "" && !moduleBuild.MatchString(version) {
					continue
				}
				fixes = append(fixes, fix{key{name, stream}, version})
			}
		}
	}
	if len(cves) == 0 && kind == "security" {
		cves = mentioned
	}
	if len(cves) == 0 {
		return nil
	}
	l.Advisories++
	for _, f := range fixes {
		known := l.fixes[f.key]
		if known == nil {
			known = map[string]string{}
			l.fixes[f.key] = known
		}
		for _, id := range cves {
			have, ok := known[id]
			if ok {
				// The package manager offers an update as long as one advisory with
				// the CVE is not installed, so the highest version counts.
				if c, err := vercmp.Compare(model.SchemeRPM, f.version, have); err != nil || c <= 0 {
					continue
				}
			} else if l.n++; l.n > maxEntries {
				return ErrTooLarge
			}
			known[id] = f.version
		}
	}
	return nil
}

func attr(t xml.StartElement, name string) string {
	for _, a := range t.Attr {
		if a.Name.Local == name {
			return a.Value
		}
	}
	return ""
}

// evr is the version of a package element, with the epoch when it is not zero.
func evr(t xml.StartElement) (string, bool) {
	epoch, version, release := attr(t, "epoch"), attr(t, "version"), attr(t, "release")
	if !versionRE.MatchString(version) || !versionRE.MatchString(release) || epoch != "" && !epochRE.MatchString(epoch) {
		return "", false
	}
	v := version + "-" + release
	if strings.Trim(epoch, "0") != "" {
		v = epoch + ":" + v
	}
	return v, true
}

// Packages returns the fixes for installed packages, sorted.
func (l *List) Packages() []model.AdvisedPackage {
	out := make([]model.AdvisedPackage, 0, len(l.fixes))
	for k, byCVE := range l.fixes {
		p := model.AdvisedPackage{Name: k.name, Module: k.module, Fixed: map[string][]string{}}
		for id, version := range byCVE {
			p.Fixed[version] = append(p.Fixed[version], id)
		}
		for _, ids := range p.Fixed {
			slices.Sort(ids)
		}
		out = append(out, p)
	}
	slices.SortFunc(out, func(a, b model.AdvisedPackage) int {
		if c := strings.Compare(a.Name, b.Name); c != 0 {
			return c
		}
		return strings.Compare(a.Module, b.Module)
	})
	return out
}

// Index is what repomd.xml, the table of contents of a repository, says about its
// advisories.
type Index struct {
	// File is the last part of the path of the advisories, "" when the repository
	// has none.
	File string
	// Time is when the repository was made.
	Time time.Time
}

var fileRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,200}$`)

// ReadIndex reads a repomd.xml.
func ReadIndex(text []byte) (Index, error) {
	var doc struct {
		XMLName  xml.Name `xml:"repomd"`
		Revision string   `xml:"revision"`
		Data     []struct {
			Type     string `xml:"type,attr"`
			Location struct {
				Href string `xml:"href,attr"`
			} `xml:"location"`
			Timestamp string `xml:"timestamp"`
		} `xml:"data"`
	}
	if err := xml.Unmarshal(text, &doc); err != nil {
		return Index{}, fmt.Errorf("repomd.xml cannot be read: %w", err)
	}
	var out Index
	for _, data := range doc.Data {
		if t := unix(data.Timestamp); t.After(out.Time) {
			out.Time = t
		}
		// Fedora also lists the file in a second packing. The first one is the one
		// that is kept, when both are there the caller looks which one it finds.
		if data.Type == "updateinfo" || data.Type == "updateinfo_zck" {
			name := data.Location.Href[strings.LastIndexByte(data.Location.Href, '/')+1:]
			if !fileRE.MatchString(name) {
				return Index{}, errors.New("repomd.xml names a file that is none")
			}
			if out.File == "" || data.Type == "updateinfo" {
				out.File = name
			}
		}
	}
	if t := unix(doc.Revision); out.Time.IsZero() {
		out.Time = t
	}
	return out, nil
}

func unix(text string) time.Time {
	var n int64
	text, _, _ = strings.Cut(strings.TrimSpace(text), ".")
	if len(text) < 9 || len(text) > 11 {
		return time.Time{}
	}
	for _, c := range []byte(text) {
		if c < '0' || c > '9' {
			return time.Time{}
		}
		n = n*10 + int64(c-'0')
	}
	return time.Unix(n, 0).UTC()
}

// decoder is an XML decoder that gives up on an element without an end.
type decoder struct {
	*xml.Decoder
	in  *limited
	ctx context.Context
}

func (d *decoder) next() (xml.Token, error) {
	if err := d.ctx.Err(); err != nil {
		return nil, err // the time of the target is over
	}
	d.in.run = maxRun
	return d.Token()
}

// limited stops a reader at a limit and remembers that it did.
type limited struct {
	r         io.Reader
	left, run int64
	over      bool
}

func (l *limited) Read(p []byte) (int, error) {
	most := min(l.left, l.run)
	if most <= 0 {
		l.over = true
		return 0, ErrTooLarge
	}
	n, err := l.r.Read(p[:min(int64(len(p)), most)])
	l.left -= int64(n)
	l.run -= int64(n)
	return n, err
}

func (l *limited) reason(err error) error {
	if l.over {
		return ErrTooLarge
	}
	return err
}
