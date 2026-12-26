package core

import (
	"context"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// What a scan measures beside its findings: which marks attackers use, what was open on
// a machine that it could not check, and how long the detections took. The filter for
// the machines of a scan stands here too.

// ExposedCounts are the exposed findings of one machine.
type ExposedCounts struct {
	Exposed   int `json:"exposed"`
	ByVersion int `json:"exposed_by_version"` // by version alone, and not in Exposed
}

// TargetFilter selects machines of a scan. A zero field selects everything.
type TargetFilter struct {
	States []TargetState
	// Part selects the machines of which something could not be read.
	Part bool
	// Used selects those with something exposed that attackers use, WasExposed those
	// that could not be checked and had something proven open before.
	Used, WasExposed bool
	// Owner and Tag are those that the machine has now. A deleted machine has none.
	Owner   string
	NoOwner bool
	Tag     string
	// Query matches a part of the name.
	Query string
	// Slower selects machines that took longer than so many seconds.
	Slower int
}

// EncodeTargetFilter and ParseTargetFilter turn it into the query of a URL and back.
// Names: state (repeated), part, used, was_exposed, owner, tag, q and slower. "owner="
// selects machines without one.
func EncodeTargetFilter(f TargetFilter) url.Values {
	q := url.Values{}
	addAll(q, "state", f.States)
	for name, on := range map[string]bool{"part": f.Part, "used": f.Used, "was_exposed": f.WasExposed} {
		if on {
			q.Set(name, "true")
		}
	}
	for name, v := range map[string]string{"owner": f.Owner, "tag": f.Tag, "q": f.Query} {
		if v != "" {
			q.Set(name, v)
		}
	}
	if f.NoOwner {
		q.Set("owner", "")
	}
	if f.Slower > 0 {
		q.Set("slower", strconv.Itoa(f.Slower))
	}
	return q
}

// TargetStates returns every state of a machine in a scan.
func TargetStates() []TargetState {
	return []TargetState{TargetQueued, TargetRunning, TargetCompleted, TargetFailed, TargetCancelled, TargetInterrupted, TargetSkipped}
}

// ParseTargetFilter reads a filter of the machines of a scan.
func ParseTargetFilter(q url.Values, ignore ...string) (TargetFilter, error) {
	var f TargetFilter
	p := filterParser{q: q}
	list(&p, "state", &f.States, TargetStates())
	var part, used, was *bool
	p.flag("part", &part)
	p.flag("used", &used)
	p.flag("was_exposed", &was)
	f.Part, f.Used, f.WasExposed = part != nil && *part, used != nil && *used, was != nil && *was
	p.text("owner", &f.Owner)
	f.NoOwner = len(q["owner"]) == 1 && strings.TrimSpace(q.Get("owner")) == ""
	p.text("tag", &f.Tag)
	p.text("q", &f.Query)
	var slower string
	if p.text("slower", &slower); slower != "" {
		n, err := strconv.Atoi(slower)
		if err != nil || n < 1 || n > 24*60*60 || strconv.Itoa(n) != slower {
			p.problem("slower", slower)
		}
		f.Slower = n
	}
	return f, p.done(ignore)
}

// Matches reports whether a machine of a scan is selected. The owner and the tags are
// those of now.
func (f TargetFilter) Matches(t ScanTarget, owner string, tags []string) bool {
	switch {
	case len(f.States) > 0 && !slices.Contains(f.States, t.State),
		f.Part && (t.State != TargetCompleted || len(t.Unknown) == 0 || strings.HasPrefix(t.Target, "http")),
		f.Used && (t.Used == nil || t.Used.Exposed+t.Used.ByVersion == 0),
		f.WasExposed && (t.Was == nil || t.Was.Exposed == 0),
		f.Owner != "" && !strings.EqualFold(f.Owner, owner),
		f.NoOwner && (owner != "" || t.Machine.ID == ""),
		f.Tag != "" && !slices.ContainsFunc(tags, func(x string) bool { return strings.EqualFold(x, f.Tag) }),
		f.Query != "" && !strings.Contains(strings.ToLower(t.Machine.Name), strings.ToLower(f.Query)),
		f.Slower > 0 && (t.StartedAt.IsZero() || t.FinishedAt.Sub(t.StartedAt) <= time.Duration(f.Slower)*time.Second):
		return false
	}
	return true
}

// AnswerChange says how the last good scan of a machine changed the answer of a
// detection there.
type AnswerChange string

const (
	AnswerNew     AnswerChange = "new"     // it has the flaw now, or has it again
	AnswerGone    AnswerChange = "gone"    // it does not have it any more
	AnswerAnother AnswerChange = "another" // another verdict than before
)

// ChangedAnswer is one machine with such a change.
type ChangedAnswer struct {
	Machine   MachineRef   `json:"machine"`
	Change    AnswerChange `json:"change"`
	FindingID string       `json:"finding_id"`
	ScanID    string       `json:"scan_id"`
	At        time.Time    `json:"at"`
}

// DetectionRuns is what the last scan did with one detection, on every machine that it
// has checked. A machine that could not be checked is not in it.
type DetectionRuns struct {
	// Machines are those that got an answer from the detection. Failed are others,
	// where it stopped with an error: it gave no answer there, and what it said before
	// stays.
	Machines int `json:"machines"`
	Failed   int `json:"failed"`
	// Changed are the machines with another answer than before, the last change first,
	// at most MaxChangedAnswers. New, Gone and Another count all of them, and every
	// other machine has the same answer as before.
	Changed []ChangedAnswer `json:"changed"`
	New     int             `json:"new"`
	Gone    int             `json:"gone"`
	Another int             `json:"another"`
	// Measured is how many of the machines have a time. Median, Longest and Total are
	// in microseconds, for these machines alone. The time to read the facts is not in
	// them, because detections share the facts.
	Measured int   `json:"measured"`
	Median   int64 `json:"median_us"`
	Longest  int64 `json:"longest_us"`
	Total    int64 `json:"total_us"`
	// Took has the time of each machine by its id.
	Took map[string]int64 `json:"took_us"`
}

// Same is how many machines have the answer that they had before.
func (d DetectionRuns) Same() int {
	return max(0, d.Machines-d.New-d.Gone-d.Another)
}

// MaxChangedAnswers bounds the names in DetectionRuns.
const MaxChangedAnswers = 50

// SetTimes fills the numbers about the time.
func (d *DetectionRuns) SetTimes(took map[string]int64) {
	d.Took, d.Measured, d.Median, d.Longest, d.Total = took, len(took), 0, 0, 0
	if len(took) == 0 {
		d.Took = map[string]int64{}
		return
	}
	list := make([]int64, 0, len(took))
	for _, us := range took {
		list = append(list, us)
		d.Total += us
	}
	slices.Sort(list)
	d.Median, d.Longest = list[len(list)/2], list[len(list)-1]
}

// MeasuredReader reads what scans have measured.
type MeasuredReader interface {
	// TargetsOf lists the machines of a scan that a filter selects, in scan order,
	// each with the owner that it has now. CountTargets is the length of that list.
	TargetsOf(ctx context.Context, scanID string, f TargetFilter, page Page) (List[ScanTarget], error)
	CountTargets(ctx context.Context, scanID string, f TargetFilter) (int, error)
	// ExposedOn counts the open findings of a machine that are exposed, and of these
	// the ones that attackers use. Those under an exception are among them.
	ExposedOn(ctx context.Context, machineID string) (all, used ExposedCounts, err error)
	// RunsOf is what the last scan of each machine did with one detection.
	RunsOf(ctx context.Context, detectionID string) (DetectionRuns, error)
	// FailedDetections says on how many machines each detection stopped with an error
	// at the last scan. A detection without a failure is not in it.
	FailedDetections(ctx context.Context) (map[string]int, error)
	// PackagesWithoutData lists what is installed on the machines and could not be
	// compared with the version data.
	PackagesWithoutData(ctx context.Context) (PackageGaps, error)
	// DataBytes says how many bytes of the database each kind of data has. It reads all
	// of it: see MeasureData.
	DataBytes(ctx context.Context) (map[DataKind]int64, error)
}

// MeasuredWriter keeps it.
type MeasuredWriter interface {
	// SaveDetectionTimes replaces the times of a machine.
	SaveDetectionTimes(ctx context.Context, machineID, scanID string, took map[string]time.Duration) error
}

// PackageGap is a package that is installed and that nothing can be compared with. A
// flaw in it is not found.
type PackageGap struct {
	Package string `json:"package"`
	// Reason is that of most of its machines. It can name the version of one of them.
	Reason   string `json:"reason"`
	Machines int    `json:"machines"`
	// First are some of the machines, by name.
	First []MachineRef `json:"first"`
}

// PackageGaps are those of all machines that are scanned, the most frequent first.
type PackageGaps struct {
	Packages []PackageGap `json:"packages"`
	// Machines have at least one of them. NotAsked are machines without a list: their
	// packages could not be read, or no version data is for their system. Nothing here
	// is about them.
	Machines int `json:"machines"`
	NotAsked int `json:"machines_not_asked"`
	// Cut counts machines that have more than MaxNotChecked. The others are missing.
	Cut int `json:"machines_cut"`
}
