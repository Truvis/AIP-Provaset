package core

import (
	"context"
	"time"

	"provaset/internal/model"
)

// FindingSpan is a period in which a finding was open and its verdict, origin,
// priority, known exploited flag and exception did not change. Trends, ages,
// times to fix and target dates of the past are computed from spans, for any
// set of machines (decision C8).
//
// The spans follow from the events of the finding and from nothing else:
// NextSpan is the one rule, and RebuildSpans applies it to a whole history.
type FindingSpan struct {
	FindingID string `json:"finding_id"`
	// Episode counts from 1. A finding that comes back starts a new one.
	Episode int       `json:"episode"`
	StartAt time.Time `json:"start_at"`
	// EndAt is zero while the span lasts.
	EndAt    time.Time     `json:"end_at,omitzero"`
	Verdict  model.Verdict `json:"verdict"`
	Priority model.Level   `json:"priority"`
	KEV      bool          `json:"kev"`
	// Accepted is true under any exception, FalseAlarm when it is one of that
	// kind.
	Accepted   bool   `json:"accepted"`
	FalseAlarm bool   `json:"false_alarm,omitempty"`
	Origin     Origin `json:"origin"`
	// EpisodeAt is when the episode began and Cause why. Every span of the
	// episode has both, so the last one tells how long it lasted.
	EpisodeAt time.Time `json:"episode_at"`
	Cause     Cause     `json:"cause"`
	StartScan string    `json:"start_scan,omitempty"`
	EndScan   string    `json:"end_scan,omitempty"`
	EndReason SpanEnd   `json:"end_reason,omitempty"`
}

// First reports whether the span is the first of its episode.
func (s FindingSpan) First() bool { return s.StartAt.Equal(s.EpisodeAt) }

// SpanEnd says why a span ended. A Resolution says that the finding was
// resolved.
type SpanEnd string

const (
	// SpanChanged: the finding stayed open, and another span follows.
	SpanChanged SpanEnd = "changed"
	// SpanRetired: the detection left the content.
	SpanRetired SpanEnd = "retired"
	// SpanMachineRemoved: the machine was deleted.
	SpanMachineRemoved SpanEnd = "machine_removed"
)

// Closes reports whether the episode ended with the span.
func (e SpanEnd) Closes() bool { return e != "" && e != SpanChanged }

// Fixed reports whether the episode ended because the flaw is gone from the
// machine. A detection that was retired, a machine that was deleted and a flaw
// that was ruled out are no fix.
func (e SpanEnd) Fixed() bool {
	return e.Closes() && e != SpanRetired && e != SpanMachineRemoved && !Resolution(e).RuledOut()
}

// SpanChange is what one event does to the spans of its finding.
type SpanChange struct {
	// Drop: the current span started at the same moment and is replaced or
	// removed. A span never has a length of zero.
	Drop bool
	// Closed is set together with Drop when the event ends the episode. The
	// span before the dropped one, when it ended at that moment, gets the
	// reason and the scan: it is now the last one of the episode.
	Closed SpanEnd
	// End is the current span with its end, nil when it stays.
	End *FindingSpan
	// Start is a new span, nil when none starts.
	Start *FindingSpan
}

// NextSpan applies an event. cur is the span of the finding that has not
// ended, or nil. An event that is older than cur counts as of the start of
// cur, so that a clock that jumps back cannot make a span end before it
// starts.
func NextSpan(cur *FindingSpan, e FindingEvent) SpanChange {
	at := time.UnixMilli(e.At.UnixMilli()).UTC() // as exact as the store
	if cur != nil && at.Before(cur.StartAt) {
		at = cur.StartAt
	}
	var change SpanChange
	end := func(reason SpanEnd) {
		if cur == nil {
			return
		}
		if at.Equal(cur.StartAt) {
			change.Drop = true
			if reason.Closes() {
				change.Closed = reason
			}
			return
		}
		ended := *cur
		ended.EndAt, ended.EndScan, ended.EndReason = at, e.ScanID, reason
		change.End = &ended
	}
	switch e.Kind {
	case EventResolved:
		reason := SpanEnd(e.Reason)
		if reason == "" {
			reason = SpanEnd(ResolvedOther)
		}
		end(reason)
	case EventRetired:
		end(SpanRetired)
	case EventMachineRemoved:
		end(SpanMachineRemoved)
	case EventOpened, EventReopened, EventChanged, EventAccepted, EventAcceptanceEnded:
		if e.After.State != FindingOpen {
			return change // the end of an exception of a closed finding
		}
		next := FindingSpan{
			FindingID: e.FindingID, Episode: e.After.Episode, StartAt: at, Verdict: e.After.Verdict, Priority: e.After.Priority,
			KEV: e.After.KEV, Accepted: e.After.Accepted, FalseAlarm: e.After.FalseAlarm, Origin: e.After.Origin, EpisodeAt: at, Cause: e.Cause, StartScan: e.ScanID,
		}
		if next.Origin == "" {
			next.Origin = OriginDetection
		}
		if cur != nil && cur.Episode == next.Episode {
			if cur.Verdict == next.Verdict && cur.Priority == next.Priority && cur.KEV == next.KEV && cur.Accepted == next.Accepted &&
				cur.FalseAlarm == next.FalseAlarm && cur.Origin == next.Origin {
				return change
			}
			next.EpisodeAt, next.Cause = cur.EpisodeAt, cur.Cause
			if at.Equal(cur.StartAt) { // still the same start
				next.StartScan = cur.StartScan
			}
		}
		end(SpanChanged)
		change.Start = &next
	}
	return change
}

// RebuildSpans computes the spans of one finding from its whole history, the
// oldest event first. The store writes the same ones event by event.
func RebuildSpans(events []FindingEvent) []FindingSpan {
	var out []FindingSpan
	for _, e := range events {
		var cur *FindingSpan
		if n := len(out); n > 0 && out[n-1].EndAt.IsZero() {
			cur = &out[n-1]
		}
		change := NextSpan(cur, e)
		if change.Drop {
			dropped := out[len(out)-1]
			out = out[:len(out)-1]
			if n := len(out); change.Closed != "" && n > 0 && out[n-1].Episode == dropped.Episode && out[n-1].EndAt.Equal(dropped.StartAt) {
				out[n-1].EndReason, out[n-1].EndScan = change.Closed, e.ScanID
			}
		}
		if change.End != nil {
			out[len(out)-1] = *change.End
		}
		if change.Start != nil {
			out = append(out, *change.Start)
		}
	}
	return out
}

// Scope is a set of machines by id, tag or owner. A machine is in it when it
// matches one of them. The zero value means all machines.
type Scope struct {
	Machines []string `json:"machine_ids,omitempty"`
	Tags     []string `json:"tags,omitempty"`
	Owners   []string `json:"owners,omitempty"`
}

// All reports whether the scope is every machine.
func (s Scope) All() bool { return len(s.Machines) == 0 && len(s.Tags) == 0 && len(s.Owners) == 0 }

// SpanFilter selects spans and episodes. Verdicts are shown verdicts:
// "exposed" leaves out what is exposed by version.
type SpanFilter struct {
	Scope      Scope
	Verdicts   []model.Verdict
	Priorities []model.Level
	KEV        *bool
}

// TrendPoint is the state at the end of one UTC day, and what happened on it.
// A line of findings is always drawn with Checked next to it: when a login is
// lost, findings stop to change and that must not look like progress.
type TrendPoint struct {
	Day Day `json:"day"`
	// Open has the open findings by priority, without those under an
	// exception. Accepted counts accepted risks and FalseAlarms false alarms.
	Open        map[model.Level]int `json:"open"`
	Accepted    int                 `json:"accepted"`
	FalseAlarms int                 `json:"false_alarms"`
	KEV         int                 `json:"kev"`
	// Opened counts episodes that started, by cause, first ones and returns
	// together. Reopened counts the returns among them.
	Opened   map[Cause]int `json:"opened"`
	Reopened int           `json:"reopened"`
	// Fixed counts episodes that ended because the flaw is gone. ClosedOther
	// counts those that ended with the detection or with the machine.
	Fixed       int `json:"fixed"`
	ClosedOther int `json:"closed_other"`
	// Machines is the number of enabled machines in the inventory, Checked
	// how many of them had a good scan within the freshness limit.
	Machines int `json:"machines"`
	Checked  int `json:"checked"`
	// ContentVersion is the content that opened findings on that day. 0 when
	// no new detection found anything, and when more than one version did.
	ContentVersion int64 `json:"content_version,omitempty"`
}

// Total is the number of open findings of the day.
func (t TrendPoint) Total() int {
	n := 0
	for _, x := range t.Open {
		n += x
	}
	return n
}

// Episode is the time from when a finding appears until it is closed. Times
// to fix and the share within target count these.
type Episode struct {
	FindingID   string        `json:"finding_id"`
	Machine     MachineRef    `json:"machine"`
	DetectionID string        `json:"detection_id"`
	Episode     int           `json:"episode"`
	StartAt     time.Time     `json:"start_at"`
	StartCause  Cause         `json:"start_cause"`
	EndAt       time.Time     `json:"end_at,omitzero"` // zero: still open
	EndReason   SpanEnd       `json:"end_reason,omitempty"`
	EndScan     string        `json:"end_scan,omitempty"`
	Verdict     model.Verdict `json:"verdict"` // the last one of the episode
	Priority    model.Level   `json:"priority"`
	KEV         bool          `json:"kev"`
	Origin      Origin        `json:"origin"`
	Accepted    bool          `json:"accepted"` // at the end, or now
}

// EpisodeFilter selects episodes. A zero time means no bound.
type EpisodeFilter struct {
	SpanFilter
	// EndedFrom (inclusive) and EndedTo (exclusive) select closed episodes.
	EndedFrom, EndedTo time.Time
	// OpenAt selects episodes that were open at the moment.
	OpenAt time.Time
}

// SpanReader answers questions about the past.
type SpanReader interface {
	// SpansOf lists the spans of one finding, the oldest first.
	SpansOf(ctx context.Context, findingID string) ([]FindingSpan, error)
	// Trend returns one point per day from and to, both included, the oldest
	// first. Checked counts machines whose last good scan was at most fresh
	// days before the end of the day.
	Trend(ctx context.Context, f SpanFilter, from, to Day, fresh int) ([]TrendPoint, error)
	// Episodes lists episodes, the one that ended last first and the open ones
	// before them.
	// ExposedMoves lists the events after one moment and up to another that
	// changed the number of exposed findings, the oldest first.
	ExposedMoves(ctx context.Context, after, until time.Time) ([]ExposedMove, error)
	// GoneFindings lists findings that ended since then without a fix, the
	// newest first. A machine that was removed is one entry.
	GoneFindings(ctx context.Context, since time.Time, limit int) ([]GoneFinding, error)
	Episodes(ctx context.Context, f EpisodeFilter, page Page) (List[Episode], error)
}

// SpanWriter repairs the spans.
type SpanWriter interface {
	// RebuildSpans computes the spans of every finding again from the events
	// and returns how many findings had other ones. It is slow and is for
	// repair and for tests.
	RebuildSpans(ctx context.Context) (int, error)
}
