package demo

import (
	"crypto/sha256"
	"embed"
	"encoding/base32"
	"encoding/json"
	"strings"
	"sync"
	"time"

	"provaset/internal/model"
)

//go:embed sample
var files embed.FS

// Now is the moment at which the clock of the sample stands.
var Now = time.Date(2026, 12, 25, 7, 40, 0, 0, time.UTC)

// Records of the files in sample/.
type (
	sampleMachine struct {
		Name, Address, OS, Platform, Tag, Owner, How string

		Internet bool
		Last     *time.Time
		Fail     *struct{ Cause, Text, Raw, Step string }
		Reduced  *struct {
			Since  day
			Facts  []string
			Reason string
		}
		// Packages has the version and the source package of each installed one.
		Packages map[string][2]string
		Unknown  []model.UnknownFact
	}
	sampleFinding struct {
		Machine, State, Work, Source string

		First  day
		Due    *day
		Result model.Finding
	}
	// likeFinding is the finding of another machine again.
	likeFinding struct {
		Detection, Machine, Like string

		First day
		Due   *day
	}
	// feedGroup are the flaws that one update of a distribution ends, found
	// from version data on some machines.
	feedGroup struct {
		OS, Package, Installed string

		First    day
		Due      day
		Machines []string
		Flaws    []flaw
	}
	flaw struct {
		ID, Fixed, Title string

		CVSS     float64
		KEV      bool
		Priority model.Level
	}
	sampleHistory struct {
		Exposed, Unchecked, Machines []int
	}
	closedFinding struct {
		ID, Machine, Old, New string

		Was       model.Verdict
		First, At day
		Due       *day
		Priority  model.Level
		KEV       bool
	}
	goneFinding struct {
		ID, Machine, What string

		At day
	}
)

// day is a date in a file.
type day struct{ time.Time }

func (d *day) UnmarshalJSON(b []byte) error {
	t, err := time.Parse(time.DateOnly, strings.Trim(string(b), `"`))
	d.Time = t
	return err
}

type sample struct {
	detections map[string]*model.Detection
	ids        []string // in the order of the file
	base, more struct {
		Machines []sampleMachine
		Findings json.RawMessage
		Feed     []feedGroup
		History  sampleHistory
	}
	one      oneFile
	findings []sampleFinding
	like     []likeFinding
	closed   struct {
		Closed []closedFinding
		Gone   []goneFinding
	}
}

// load reads the files once. They are part of the program, so a mistake in
// them is a mistake of the program.
var load = sync.OnceValue(func() *sample {
	s := &sample{detections: map[string]*model.Detection{}}
	read := func(name string, v any) {
		data, err := files.ReadFile("sample/" + name)
		if err == nil {
			err = json.Unmarshal(data, v)
		}
		if err != nil {
			panic("demo: " + name + ": " + err.Error())
		}
	}
	var d struct{ Detections []*model.Detection }
	read("detections.json", &d)
	for _, x := range d.Detections {
		if forPictures {
			x.Provenance.ReviewedBy = nil
		}
		s.detections[x.ID] = x
		s.ids = append(s.ids, x.ID)
	}
	read("machines41.json", &s.base)
	read("machines500.json", &s.more)
	if forPictures {
		s.one = scanOfPictures().one
	} else {
		read("one.json", &s.one)
	}
	read("closed41.json", &s.closed)
	for raw, v := range map[*json.RawMessage]any{&s.base.Findings: &s.findings, &s.more.Findings: &s.like} {
		if err := json.Unmarshal(*raw, v); err != nil {
			panic("demo: " + err.Error())
		}
	}
	return s
})

// ID is the id of an object of the sample. It follows from its name, so that
// an address in a test or a bookmark stays good.
func ID(kind, name string) string {
	sum := sha256.Sum256([]byte(kind + "/" + name))
	return strings.ToLower(base32.StdEncoding.EncodeToString(sum[:]))[:26]
}

func digest(text string) [32]byte { return sha256.Sum256([]byte(text)) }
