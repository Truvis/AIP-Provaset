package core

import (
	"context"
	"maps"
	"slices"
	"time"

	"provaset/internal/model"
)

// What is to be fixed on one machine, for its pages: beside a package, and along the time.

// PackageThing is the thing to fix that a source package of a machine belongs to.
type PackageThing struct {
	Key  string   `json:"key"`
	Kind VulnKind `json:"kind"`
	// Severity is the worst of everything that is open in the package: an update and a setting
	// are two things. Things is how many there are, and the rest is about the first of them.
	Severity model.Level `json:"severity"`
	Things   int         `json:"things"`
	// UnreadRating is true when only detections that no person has read give it that severity.
	UnreadRating bool `json:"unread_rating,omitempty"`
	// Fix is what is left to do. FixRestart says that the repaired version is installed and
	// that the old one still runs.
	Fix FixKind `json:"fix"`
	// CVEs counts its flaws on this machine by their answer.
	CVEs AnswerCounts `json:"applies_counts"`
}

// MachineThings are the things to fix on one machine.
type MachineThings struct {
	// Packages has them by the name of the source package. Decided has those of which
	// everything open was accepted, or called a false alarm: their flaws are still there.
	Packages map[string]PackageThing `json:"packages"`
	Decided  map[string]DecidedThing `json:"decided"`
	// Kernel is the fix of its kernel, "" when nothing is open there.
	Kernel FixKind `json:"kernel,omitempty"`
}

// DecidedThing is a thing that somebody has decided about.
type DecidedThing struct {
	Key    string     `json:"key"`
	Status VulnStatus `json:"status"`
}

func (s *VulnService) OnMachine(ctx context.Context, p Principal, machineID string) (MachineThings, error) {
	out := MachineThings{Packages: map[string]PackageThing{}, Decided: map[string]DecidedThing{}}
	if err := p.Require(RoleViewer); err != nil {
		return out, err
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) (MachineThings, error) {
		f := FindingFilter{Machines: []string{machineID}, States: []FindingState{FindingOpen}}
		things, err := s.things(ctx, r, FindingFilter{Machines: f.Machines})
		if err != nil {
			return out, err
		}
		of, rankOf := map[string]Fix{}, map[string]int{} // the first one of each package, and its own severity
		for fix, t := range things {
			if fix.Package == "" {
				continue
			}
			if t.decided() {
				if old, known := out.Decided[fix.Package]; !known || old.Status != VulnAccepted && t.Status == VulnAccepted {
					out.Decided[fix.Package] = DecidedThing{Key: t.Key, Status: t.Status}
				}
				continue
			}
			// An update and a setting of one package: what somebody installs comes first, and
			// then the worse one. The severity is that of the worst.
			old, known := out.Packages[fix.Package]
			next := old
			if !known || old.Kind != VulnUpdate && t.Kind == VulnUpdate || old.Kind == t.Kind && t.Severity.Rank() > rankOf[fix.Package] {
				next = PackageThing{Key: t.Key, Kind: t.Kind, Fix: t.Fix.Kind}
				of[fix.Package], rankOf[fix.Package] = fix, t.Severity.Rank()
			}
			next.Severity, next.Things, next.UnreadRating = t.Severity, old.Things+1, t.UnreadRating
			switch {
			case known && old.Severity.Rank() > t.Severity.Rank():
				next.Severity, next.UnreadRating = old.Severity, old.UnreadRating
			case known && old.Severity.Rank() == t.Severity.Rank():
				next.UnreadRating = old.UnreadRating && t.UnreadRating
			}
			out.Packages[fix.Package] = next
			if t.Fix.Kernel() {
				out.Kernel = t.Fix.Kind
			}
		}
		if len(of) == 0 {
			return out, nil
		}
		packages := slices.Sorted(maps.Keys(of))
		fixes := make([]Fix, len(packages))
		for i, name := range packages {
			fixes[i] = of[name]
		}
		counts, err := r.VulnFlawCounts(ctx, f, fixes)
		if err != nil {
			return out, err
		}
		for _, c := range counts {
			x := out.Packages[packages[c.Thing]]
			x.CVEs.Add(c.Answer, c.N)
			out.Packages[packages[c.Thing]] = x
		}
		return out, nil
	})
}

// ThingStep says what a scan changed about a thing to fix on a machine.
type ThingStep string

const (
	// ThingNew: nothing of it was open before.
	ThingNew ThingStep = "new"
	// ThingMore and ThingLess: it was there, and it has more or fewer CVEs now.
	ThingMore ThingStep = "more"
	ThingLess ThingStep = "less"
	// ThingFixed: nothing of it is open any more about which somebody can do something. What
	// waits for its maker does not take that back: see ScanThing.
	ThingFixed ThingStep = "fixed"
	// ThingDropped: the detection or the line that said so has left the content, and nobody looks
	// for it any more. Nothing shows that anything was repaired.
	ThingDropped ThingStep = "dropped"
)

// ThingSteps returns every step.
func ThingSteps() []ThingStep {
	return []ThingStep{ThingNew, ThingMore, ThingLess, ThingFixed, ThingDropped}
}

// ThingChange is what one scan changed about one thing to fix on a machine.
type ThingChange struct {
	ScanID string    `json:"scan_id,omitempty"`
	At     time.Time `json:"at"`
	Step   ThingStep `json:"step"`
	Key    string    `json:"key"`
	Name   string    `json:"name"`
	// Waits is true for what its maker has not repaired yet.
	Waits bool `json:"waits,omitempty"`
	// CVEs came or went with this scan, and Severity is that of the worst of them. Left is how
	// many of something fixed wait for the maker.
	CVEs     int         `json:"cves"`
	Left     int         `json:"left,omitempty"`
	Severity model.Level `json:"severity,omitempty"`
	// Gone is true when nothing was repaired: the package was removed, or the content says now
	// that the machine does not have the flaw.
	Gone bool `json:"gone,omitempty"`
	// RuledOut is set when the machine is as it was, as in ScanNews.RuledOut: CauseContent
	// when the content says now that it does not have the flaw, CauseAccess when it could be
	// read for the first time.
	RuledOut Cause `json:"ruled_out,omitempty"`
	// Unread is true when only detections that no person has read have found what came or went.
	Unread bool `json:"unread,omitempty"`
	// NoPage is true when the thing has no page any more.
	NoPage bool `json:"-"`
}

// MachineEventRow counts what one scan opened or closed of one fix on a machine.
type MachineEventRow struct {
	ScanID         string
	At             time.Time
	Fix            Fix
	Opened, Closed int
	// Updated is how many of Closed ended because a repaired version was read. Ruled is how
	// many ended although the machine is as it was, and RuledBy why. Dropped is how many nobody
	// looks for any more.
	Updated, Ruled, Dropped int
	RuledBy                 Cause
	// Unread is how many of Opened and Closed only detections have found that no person has read.
	Unread int
	// Flaw is the title of a flaw of it, for a setting.
	Flaw string
	// Severity is that of its worst flaw in this row.
	Severity model.Level
}

// HistoryOf says what every scan of a machine changed about what is to be fixed there, the
// newest first. Something is fixed when nothing of it is left that somebody can do, as in the
// list of vulnerabilities and on the page of a scan.
func (s *VulnService) HistoryOf(ctx context.Context, p Principal, machineID string) ([]ThingChange, error) {
	if err := p.Require(RoleViewer); err != nil {
		return nil, err
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) ([]ThingChange, error) {
		rows, err := r.MachineEvents(ctx, machineID)
		if err != nil {
			return nil, err
		}
		slices.SortStableFunc(rows, func(a, b MachineEventRow) int { return a.At.Compare(b.At) })
		open, work := map[Fix]int{}, map[Fix]int{} // work are those of open that do not wait for their maker
		var out []ThingChange
		for i := 0; i < len(rows); {
			// The rows of one scan. An update and the restart after it are one thing.
			end := i
			var order []Fix
			sum := map[Fix]*MachineEventRow{}
			did := maps.Clone(work)
			for ; end < len(rows) && rows[end].At.Equal(rows[i].At) && rows[end].ScanID == rows[i].ScanID; end++ {
				x := rows[end]
				thing := x.Fix.Thing()
				y := sum[thing]
				if y == nil {
					y = &MachineEventRow{ScanID: x.ScanID, At: x.At, Fix: x.Fix, Flaw: x.Flaw, Severity: model.LevelUnknown}
					sum[thing], order = y, append(order, thing)
				}
				if y.Fix.Kind.Waits() && !x.Fix.Kind.Waits() {
					y.Fix = x.Fix
				}
				if !x.Fix.Kind.Waits() {
					work[thing] += x.Opened - x.Closed
				}
				y.Opened, y.Closed, y.Updated, y.Severity = y.Opened+x.Opened, y.Closed+x.Closed, y.Updated+x.Updated, worseLevel(y.Severity, x.Severity)
				y.Ruled, y.RuledBy, y.Dropped, y.Unread = y.Ruled+x.Ruled, max(y.RuledBy, x.RuledBy), y.Dropped+x.Dropped, y.Unread+x.Unread
			}
			for _, thing := range order {
				x := sum[thing]
				was := open[thing]
				now := max(0, was+x.Opened-x.Closed)
				open[thing] = now
				v := Vulnerability{Fix: x.Fix, Name: ProgramName(thing.Package), Flaw: x.Flaw}
				v.say("")
				c := ThingChange{ScanID: x.ScanID, At: x.At, Key: thing.Key(), Name: v.Title, Waits: x.Fix.Kind.Waits(), CVEs: x.Opened, Severity: x.Severity, Step: ThingNew, Unread: x.Unread == x.Opened+x.Closed}
				if c.Waits {
					c.Name = v.Name
				}
				switch {
				case was == 0 && now == 0:
					continue // it came and went within one scan
				case was == 0:
				case now == 0 || did[thing] > 0 && work[thing] <= 0:
					c.Left = now
					switch c.Step, c.CVEs, c.Gone = ThingFixed, x.Closed, x.Updated == 0; {
					case x.Ruled == x.Closed:
						c.Gone, c.RuledOut = true, x.RuledBy
					case x.Ruled+x.Dropped == x.Closed:
						c.Step, c.Gone = ThingDropped, false
					}
				case x.Opened > x.Closed:
					c.Step, c.CVEs = ThingMore, x.Opened-x.Closed
				case x.Closed > x.Opened:
					c.Step, c.CVEs = ThingLess, x.Closed-x.Opened
				default:
					continue // as many came as went
				}
				out = append(out, c)
			}
			i = end
		}
		var things []Fix
		for thing := range open {
			things = append(things, thing)
		}
		known, _, err := s.withPage(ctx, r, things)
		if err != nil {
			return nil, err
		}
		has := map[string]bool{}
		for thing, yes := range known {
			has[thing.Key()] = yes
		}
		for i := range out {
			out[i].NoPage = !has[out[i].Key]
		}
		slices.Reverse(out)
		return out, nil
	})
}
