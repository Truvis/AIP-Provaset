package recognise

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"provaset/internal/outside/greet"
	"provaset/internal/outside/sweep"
)

// Recording is what one device or program really said, with the truth about it
// from another source: the package manager, the label of an image, a person.
// It lies in lab/recordings and is never shipped.
type Recording struct {
	SchemaVersion string `json:"schema_version"`
	// Name is the name of the file, for example "openssh-debian-12.5".
	Name string `json:"name"`
	Date string `json:"date"`
	// By says who ran it: "lab" for our own containers.
	By     string `json:"by"`
	Source Source `json:"source"`
	Truth  Truth  `json:"truth"`
	// Exchanges are the answers, byte by byte.
	Exchanges []Exchange `json:"exchanges"`
}

// Source says where the software came from.
type Source struct {
	// Image is a reference with its digest.
	Image string `json:"image"`
	// Package is what the package manager says, name and version.
	Package string `json:"package,omitempty"`
	// Setting says what was changed before the recording. "as shipped" for
	// nothing.
	Setting string `json:"setting"`
}

// Truth is what a perfect rule would say. A rule that says nothing about a part
// of it is right as well.
type Truth struct {
	Kind     sweep.Kind     `json:"kind,omitempty"`
	Maker    string         `json:"maker,omitempty"`
	Product  string         `json:"product,omitempty"`
	Version  string         `json:"version,omitempty"`
	Programs []TruthProgram `json:"programs"`
}

// TruthProgram is a program that really runs there.
type TruthProgram struct {
	Port           int    `json:"port"`
	Product        string `json:"product"`
	Version        string `json:"version"`
	PackageVersion string `json:"package_version,omitempty"`
}

// Exchange is one question and its answer.
type Exchange struct {
	Question    greet.Question `json:"question"`
	Port        int            `json:"port"`
	Bytes       []byte         `json:"bytes,omitempty"` // base64 in the file
	Certificate []byte         `json:"certificate,omitempty"`
	TLSVersion  string         `json:"tls_version,omitempty"`
}

var (
	recordingName = regexp.MustCompile(`^[a-z0-9]+([.-][a-z0-9]+)*$`)
	cookieValue   = regexp.MustCompile(`(?im)^(set-cookie: *[^=\r\n]{1,100}=)[^;\r\n]*`)
)

// Forget removes the values of cookies from the bytes of an answer. Their names
// are enough to know a product.
func Forget(b []byte) []byte {
	head, body, cut := strings.Cut(string(b), "\r\n\r\n")
	if !strings.HasPrefix(head, "HTTP/") {
		return b
	}
	head = cookieValue.ReplaceAllString(head, "${1}x")
	if cut {
		return []byte(head + "\r\n\r\n" + body)
	}
	return []byte(head)
}

// Host is the recording as a run would see it.
func (r *Recording) Host() sweep.Host {
	h := sweep.Host{}
	for _, x := range r.Exchanges {
		if !slices.Contains(h.Open, x.Port) {
			h.Open = append(h.Open, x.Port)
		}
		for _, a := range greet.Decode(x.Question, uint16(x.Port), greet.Raw{Bytes: x.Bytes, Certificate: x.Certificate, TLSVersion: x.TLSVersion}) {
			h.Answers = append(h.Answers, sweep.PortAnswer{Port: x.Port, Answer: a})
		}
	}
	return h
}

// ParseRecording reads a file of lab/recordings.
func ParseRecording(data []byte) (*Recording, error) {
	var r Recording
	if len(data) > MaxBytes {
		return nil, errors.New("the recording is too large")
	}
	if err := strict(data, &r); err != nil {
		return nil, err
	}
	switch {
	case r.SchemaVersion != SchemaVersion, !recordingName.MatchString(r.Name):
		return nil, errors.New("schema_version or name is wrong")
	case r.Source.Image == "" || r.Source.Setting == "" || r.Date == "" || r.By == "":
		return nil, errors.New("it does not say where it comes from")
	case len(r.Exchanges) == 0:
		return nil, errors.New("it holds no answer")
	}
	for _, x := range r.Exchanges {
		if !slices.Contains(greet.Questions(), x.Question) || x.Port < 1 || x.Port > 65535 {
			return nil, fmt.Errorf("there is no question %q", clip(string(x.Question)))
		}
	}
	return &r, nil
}

// ReadProducts reads content/fingerprints, in the order of the names.
func ReadProducts(dir string) ([]Product, error) {
	return readAll(dir, func(name string, data []byte) (Product, error) {
		p, err := ParseProduct(data)
		if err != nil {
			return Product{}, err
		}
		if p.ID != name {
			return Product{}, fmt.Errorf("the id %s is not the name of the file", p.ID)
		}
		return *p, nil
	})
}

// ReadRecordings reads lab/recordings.
func ReadRecordings(dir string) ([]Recording, error) {
	return readAll(dir, func(name string, data []byte) (Recording, error) {
		r, err := ParseRecording(data)
		if err != nil {
			return Recording{}, err
		}
		if r.Name != name {
			return Recording{}, fmt.Errorf("the name %s is not the name of the file", r.Name)
		}
		return *r, nil
	})
}

func readAll[T any](dir string, parse func(name string, data []byte) (T, error)) ([]T, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		return nil, err
	}
	var out []T
	var problems []error
	for _, f := range files { // sorted
		data, err := os.ReadFile(f)
		if err == nil {
			var x T
			if x, err = parse(strings.TrimSuffix(filepath.Base(f), ".json"), data); err == nil {
				out = append(out, x)
				continue
			}
		}
		problems = append(problems, fmt.Errorf("%s: %w", f, err))
	}
	return out, errors.Join(problems...)
}

// Fault is a rule that says something wrong about a recording, or a product
// that no recording proves.
type Fault struct{ Recording, Rule, Problem string }

func (f Fault) String() string {
	return strings.Trim(f.Recording+": "+f.Rule+": "+f.Problem, ": ")
}

// Score is how much the rules know about the recordings.
type Score struct {
	Recordings int
	// Of the recordings: how many got the right product of the device, the
	// right version of it, the right program and its version.
	Device, DeviceVersion, Program, ProgramVersion int
	// Unknown are recordings about which no rule says anything.
	Unknown []string
}

// partOf reports whether a version is the true one or its beginning: a server
// that says 9.9 and is 9.9p2 says too little and nothing wrong.
func partOf(said, truth string) bool {
	rest, ok := strings.CutPrefix(truth, said)
	return ok && (rest == "" || rest[0] < '0' || rest[0] > '9')
}

// Prove tries every rule on every recording, also on those that its author has
// not seen and on those of all other products. One wrong name is a fault. A
// name or a version that is missing is none.
func Prove(products []Product, recordings []Recording) (Score, []Fault) {
	rules := NewRules(products)
	byName := map[string]*Recording{}
	var faults []Fault
	score := Score{Recordings: len(recordings)}
	for i := range recordings {
		rec := &recordings[i]
		byName[rec.Name] = rec
		wrong := func(rule, format string, args ...any) {
			faults = append(faults, Fault{rec.Name, rule, fmt.Sprintf(format, args...)})
		}
		v, truth := rules.Recognise(rec.Host()), rec.Truth
		for _, x := range []struct {
			what  string
			got   Value
			truth string
		}{{"kind", v.Kind, string(truth.Kind)}, {"maker", v.Maker, truth.Maker}, {"product", v.Product, truth.Product}, {"version", v.Version, truth.Version}} {
			if x.got.Text != "" && x.got.Text != x.truth && x.got.Grade != FromPort {
				wrong(x.got.Rule, "the %s is %q and not %q", x.what, x.truth, x.got.Text)
			}
		}
		if v.Disagree != "" {
			wrong("", "%s", v.Disagree)
		}
		if v.Product.Text != "" {
			score.Device++
		}
		if v.Version.Text != "" {
			score.DeviceVersion++
		}
		named, versioned := false, false
		for _, run := range v.Programs {
			i := slices.IndexFunc(truth.Programs, func(p TruthProgram) bool { return p.Port == run.Port && p.Product == run.Product })
			if i < 0 {
				wrong(run.Rule, "%s does not run on port %d", run.Product, run.Port)
				continue
			}
			named = true
			p := truth.Programs[i]
			if run.Version != "" && !partOf(run.Version, p.Version) {
				wrong(run.Rule, "the version of %s is %q and not %q", run.Product, p.Version, run.Version)
			}
			if run.PackageVersion != "" && !strings.HasSuffix(p.PackageVersion, run.PackageVersion) {
				wrong(run.Rule, "the package of %s is %q and not %q", run.Product, p.PackageVersion, run.PackageVersion)
			}
			versioned = versioned || run.Version != ""
		}
		if named {
			score.Program++
		}
		if versioned {
			score.ProgramVersion++
		}
		if len(v.Programs) == 0 && v.Product.Text == "" {
			score.Unknown = append(score.Unknown, rec.Name)
		}
	}
	for _, p := range products {
		for i := range p.Rules {
			rule := &p.Rules[i]
			for _, name := range rule.Recordings {
				rec := byName[name]
				if rec == nil {
					faults = append(faults, Fault{name, rule.ID, "this recording does not exist"})
					continue
				}
				if !slices.ContainsFunc(rec.Host().Answers, func(a sweep.PortAnswer) bool { _, ok := rule.fits(a.Answer); return ok }) {
					faults = append(faults, Fault{name, rule.ID, "the rule does not fit the recording that should prove it"})
				}
			}
		}
	}
	return score, faults
}
