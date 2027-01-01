// Package recognise turns what a device said into what it is
// (docs/PLATFORMS.md section 2.7 and stage 5).
//
// The rules are signed content and no code. One file per product lies in
// content/fingerprints, and a release packs them into one file that names the
// index it belongs to. A rule can only read the named fields of an answer with
// patterns that take linear time. It can not choose what is sent.
//
// Every value of a result says where it comes from and how sure it is. What
// contradicts itself is left out and reported, and a device that no rule knows
// is "found, not known", with what it said.
package recognise

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"

	"provaset/internal/outside/greet"
	"provaset/internal/outside/sweep"
)

// SchemaVersion of the rule files and of the packed file.
const SchemaVersion = "1.0"

// Limits of the packed file. It is read before anything trusts it.
const (
	MaxBytes      = 4 << 20
	maxProducts   = 2000
	maxRules      = 50 // of one product
	maxPattern    = 400
	maxText       = 100
	maxRecordings = 200
)

// Grade says how sure a value is.
type Grade string

const (
	// Said: the device says it about itself, word for word.
	Said Grade = "said"
	// Derived: it follows from what the device says by a rule, for example the
	// release of Ubuntu from the version of its SSH server.
	Derived Grade = "derived"
	// FromPort: it follows from which ports are open.
	FromPort Grade = "port"
)

// Product is one file of content/fingerprints: all rules about one product.
type Product struct {
	SchemaVersion string `json:"schema_version"`
	// ID is the name of the file, for example "openssh".
	ID string `json:"id"`
	// Name and Maker are what people read.
	Name  string `json:"name"`
	Maker string `json:"maker"`
	// Review says whether a person has read the rules.
	Review Review `json:"review"`
	Rules  []Rule `json:"rules"`
}

// Review is the look of a person at a file.
type Review struct {
	State string `json:"state"` // unreviewed or approved
	By    string `json:"by,omitempty"`
}

// Rule reads one answer. The first rule of a product that fits an answer
// counts, so the exact ones stand first.
type Rule struct {
	ID string `json:"id"`
	// Service is the one whose answer the rule reads, see greet.Fields.
	Service string `json:"service"`
	// Match has a pattern (RE2) per field. All of them have to fit. The named
	// groups version, revision, release and model can be used below as
	// ${version}.
	Match map[string]string `json:"match"`
	// Program is what runs on the port. nil when the rule only speaks about the
	// device.
	Program *Program `json:"program,omitempty"`
	// Device is what the whole device is.
	Device *Device `json:"device,omitempty"`
	// Recordings are the names of the recordings that the rule was written from.
	// The tests try it on all others as well.
	Recordings []string `json:"recordings"`
	// Note says to the next reader why the rule is as it is.
	Note string `json:"note,omitempty"`

	patterns map[string]*regexp.Regexp
}

// Program says which version runs. The name is that of the product.
type Program struct {
	Version string `json:"version,omitempty"`
	// Package and PackageVersion are those of the distribution, when the
	// answer names them exactly.
	Package        string `json:"package,omitempty"`
	PackageVersion string `json:"package_version,omitempty"`
}

// Device says what the device is.
type Device struct {
	Kind    sweep.Kind `json:"kind,omitempty"`
	Maker   string     `json:"maker,omitempty"`
	Product string     `json:"product,omitempty"`
	Version string     `json:"version,omitempty"`
	// Grade is said or derived.
	Grade Grade `json:"grade"`
}

// Set is the packed file of a release.
type Set struct {
	SchemaVersion string `json:"schema_version"`
	// Holds tells this file apart from the others that the same key signs.
	Holds string `json:"holds"`
	// IndexSHA256 is the digest of the index of the same release. A set of an
	// older release is refused that way.
	IndexSHA256 string    `json:"index_sha256"`
	Products    []Product `json:"products"`
}

// Holds is the only value of Set.Holds.
const Holds = "fingerprints"

var (
	idPattern = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	filled    = regexp.MustCompile(`\$\{([a-z]+)\}`)
	groups    = []string{"version", "revision", "release", "model", "maker"}
)

func strict(data []byte, into any) error {
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(into); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("something stands behind the document")
	}
	return nil
}

// ParseProduct reads a file of content/fingerprints.
func ParseProduct(data []byte) (*Product, error) {
	if len(data) > MaxBytes {
		return nil, errors.New("the file is too large")
	}
	var p Product
	if err := strict(data, &p); err != nil {
		return nil, err
	}
	if err := p.prepare(); err != nil {
		return nil, err
	}
	return &p, nil
}

// ParseSet reads the packed file. The caller has checked the signature.
func ParseSet(data []byte) (*Set, error) {
	if len(data) > MaxBytes {
		return nil, errors.New("the file is too large")
	}
	var s Set
	if err := strict(data, &s); err != nil {
		return nil, err
	}
	switch {
	case s.SchemaVersion != SchemaVersion:
		return nil, fmt.Errorf("unknown schema_version %q", clip(s.SchemaVersion))
	case s.Holds != Holds:
		return nil, fmt.Errorf("this file holds %q and no fingerprints", clip(s.Holds))
	case len(s.Products) > maxProducts:
		return nil, errors.New("too many products")
	}
	seen := map[string]bool{}
	for i := range s.Products {
		p := &s.Products[i]
		if err := p.prepare(); err != nil {
			return nil, err
		}
		if seen[p.ID] {
			return nil, fmt.Errorf("%s stands twice", p.ID)
		}
		seen[p.ID] = true
	}
	return &s, nil
}

func clip(s string) string { return greet.Clean(s[:min(len(s), 60)]) }

// prepare checks a product and compiles its patterns.
func (p *Product) prepare() error {
	bad := func(format string, args ...any) error {
		return fmt.Errorf("fingerprint %s: %s", clip(p.ID), fmt.Sprintf(format, args...))
	}
	switch {
	case p.SchemaVersion != SchemaVersion:
		return bad("unknown schema_version %q", clip(p.SchemaVersion))
	case !idPattern.MatchString(p.ID) || len(p.ID) > maxText:
		return bad("the id is a word such as openssh")
	case !isText(p.Name) || p.Name == "" || !isText(p.Maker):
		return bad("name and maker are short texts")
	case p.Review.State != "unreviewed" && p.Review.State != "approved", (p.Review.State == "approved") != (p.Review.By != ""), !isText(p.Review.By):
		return bad("review is unreviewed, or approved by a person")
	case len(p.Rules) == 0 || len(p.Rules) > maxRules:
		return bad("it has %d rules", len(p.Rules))
	}
	seen := map[string]bool{}
	for i := range p.Rules {
		r := &p.Rules[i]
		if err := r.prepare(p.ID); err != nil {
			return bad("rule %s: %v", clip(r.ID), err)
		}
		if seen[r.ID] {
			return bad("rule %s stands twice", r.ID)
		}
		seen[r.ID] = true
	}
	return nil
}

func isText(s string) bool { return len(s) <= maxText && s == greet.Clean(s) }

func (r *Rule) prepare(product string) error {
	if !idPattern.MatchString(r.ID) || r.ID != product && !strings.HasPrefix(r.ID, product+"-") || len(r.ID) > maxText {
		return errors.New("the id begins with the one of the product")
	}
	fields, ok := greet.Fields()[r.Service]
	if !ok {
		return fmt.Errorf("there is no service %q", clip(r.Service))
	}
	if len(r.Match) == 0 {
		return errors.New("it has no pattern")
	}
	r.patterns = map[string]*regexp.Regexp{}
	var names []string
	for field, pattern := range r.Match {
		if !slices.Contains(fields, field) {
			return fmt.Errorf("%s has no field %q", r.Service, clip(field))
		}
		if len(pattern) > maxPattern {
			return fmt.Errorf("the pattern for %s is too long", field)
		}
		// A pattern in the middle of a text finds the name of a product in the
		// greeting that somebody wrote about it.
		tree, err := syntax.Parse(pattern, syntax.Perl)
		if err != nil || !strings.HasPrefix(pattern, "^") || tree.Op == syntax.OpAlternate {
			return fmt.Errorf("the pattern for %s has to be RE2 and to begin with ^", field)
		}
		re, err := regexp.Compile(pattern)
		if err != nil {
			return fmt.Errorf("the pattern for %s: %w", field, err)
		}
		for _, name := range re.SubexpNames() {
			if name == "" {
				continue
			}
			if !slices.Contains(groups, name) || slices.Contains(names, name) {
				return fmt.Errorf("the group %q is unknown or stands twice", clip(name))
			}
			names = append(names, name)
		}
		r.patterns[field] = re
	}
	if r.Program == nil && r.Device == nil {
		return errors.New("it says nothing")
	}
	var values []string
	if g := r.Program; g != nil {
		values = append(values, g.Version, g.Package, g.PackageVersion)
		if (g.Package == "") != (g.PackageVersion == "") {
			return errors.New("package and package_version belong together")
		}
	}
	if d := r.Device; d != nil {
		if d.Kind != sweep.Unknown && !slices.Contains(sweep.Kinds(), d.Kind) {
			return fmt.Errorf("there is no kind %q", clip(string(d.Kind)))
		}
		if d.Kind == sweep.Industrial {
			return errors.New("a controller is recognised by its port and never asked")
		}
		if d.Grade != Said && d.Grade != Derived {
			return errors.New("the grade is said or derived")
		}
		if d.Version != "" && d.Product == "" {
			return errors.New("a version needs a product")
		}
		values = append(values, d.Maker, d.Product, d.Version)
	}
	for _, v := range values {
		if !isText(v) {
			return errors.New("a value is no short text")
		}
		for _, m := range filled.FindAllStringSubmatch(v, -1) {
			if !slices.Contains(names, m[1]) {
				return fmt.Errorf("no pattern has the group %q", m[1])
			}
		}
		if strings.Contains(filled.ReplaceAllString(v, ""), "$") {
			return errors.New("a $ stands only in front of {group}")
		}
	}
	if len(r.Note) > 300 || r.Note != greet.Clean(r.Note) {
		return errors.New("the note is one line of at most 300 characters")
	}
	if len(r.Recordings) == 0 || len(r.Recordings) > maxRecordings {
		return errors.New("no recording proves it")
	}
	for _, name := range r.Recordings {
		if !recordingName.MatchString(name) {
			return fmt.Errorf("%q is no name of a recording", clip(name))
		}
	}
	return nil
}

// fits returns the groups when every pattern of the rule fits the answer.
func (r *Rule) fits(a greet.Answer) (map[string]string, bool) {
	if a.Service != r.Service {
		return nil, false
	}
	out := map[string]string{}
	for field, re := range r.patterns {
		value, there := a.Fields[field]
		if !there {
			return nil, false
		}
		m := re.FindStringSubmatch(value)
		if m == nil {
			return nil, false
		}
		for i, name := range re.SubexpNames() {
			if name != "" {
				out[name] = m[i]
			}
		}
	}
	return out, true
}

// fill puts the groups into a value. A group without text makes the whole
// value empty: "version unknown" and not "version -deb12".
func fill(value string, with map[string]string) string {
	empty := false
	out := filled.ReplaceAllStringFunc(value, func(s string) string {
		v := with[s[2:len(s)-1]]
		empty = empty || v == ""
		return v
	})
	if empty {
		return ""
	}
	return greet.Clean(out)
}
