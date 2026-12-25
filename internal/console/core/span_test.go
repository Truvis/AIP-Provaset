package core

import (
	"fmt"
	"math/rand/v2"
	"reflect"
	"strings"
	"testing"
	"time"

	"provaset/internal/model"
	"provaset/internal/vercmp"
)

// spansText is a short form of spans, for comparing.
func spansText(spans []FindingSpan) string {
	var parts []string
	for _, s := range spans {
		end := "..."
		if !s.EndAt.IsZero() {
			end = fmt.Sprint(int(s.EndAt.Sub(t0).Hours()/24)) + " " + string(s.EndReason)
		}
		text := fmt.Sprintf("%d: %d to %s %s %s", s.Episode, int(s.StartAt.Sub(t0).Hours()/24), end, s.Verdict, s.Priority)
		if s.Accepted {
			text += " accepted"
		}
		if s.First() {
			text += " first by " + string(s.Cause)
		}
		parts = append(parts, text)
	}
	return strings.Join(parts, "\n")
}

func TestSpans(t *testing.T) {
	exposed, unknown := model.VerdictExposed, model.VerdictAffectedExposureUnknown
	at := func(day float64) time.Time { return t0.Add(time.Duration(day * 24 * float64(time.Hour))) }
	ev := func(day float64, kind EventKind, episode int, v model.Verdict, accepted bool, reason string) FindingEvent {
		state := FindingOpen
		switch kind {
		case EventResolved:
			state = FindingResolved
		case EventRetired:
			state = FindingRetired
		case EventMachineRemoved:
			state = FindingRemoved
		}
		return FindingEvent{FindingID: "f", At: at(day), Kind: kind, Cause: CauseMachine, ScanID: fmt.Sprint("s", day), Reason: reason,
			After: FindingSnapshot{State: state, Episode: episode, Verdict: v, Priority: model.LevelHigh, Accepted: accepted}}
	}
	for _, tc := range []struct {
		name   string
		events []FindingEvent
		want   string
	}{
		{"nothing", nil, ""},
		{"still open", []FindingEvent{ev(0, EventOpened, 1, exposed, false, "")}, "1: 0 to ... exposed high first by machine"},
		{"fixed", []FindingEvent{ev(0, EventOpened, 1, exposed, false, ""), ev(5, EventResolved, 1, exposed, false, "fixed_version")},
			"1: 0 to 5 fixed_version exposed high first by machine"},
		{"changed, then fixed", []FindingEvent{ev(0, EventOpened, 1, unknown, false, ""), ev(2, EventChanged, 1, exposed, false, ""), ev(5, EventResolved, 1, exposed, false, "")},
			"1: 0 to 2 changed affected_exposure_unknown high first by machine\n1: 2 to 5 not_affected exposed high"},
		{"another version only: the period goes on", []FindingEvent{ev(0, EventOpened, 1, exposed, false, ""), ev(2, EventChanged, 1, exposed, false, "")},
			"1: 0 to ... exposed high first by machine"},
		{"accepted for a time", []FindingEvent{ev(0, EventOpened, 1, exposed, false, ""), ev(1, EventAccepted, 1, exposed, true, "r"), ev(4, EventAcceptanceEnded, 1, exposed, false, "expired")},
			"1: 0 to 1 changed exposed high first by machine\n1: 1 to 4 changed exposed high accepted\n1: 4 to ... exposed high"},
		{"comes back", []FindingEvent{ev(0, EventOpened, 1, exposed, false, ""), ev(5, EventResolved, 1, exposed, false, "package_gone"), ev(9, EventReopened, 2, unknown, false, "")},
			"1: 0 to 5 package_gone exposed high first by machine\n2: 9 to ... affected_exposure_unknown high first by machine"},
		{"retired and later resolved: one end", []FindingEvent{ev(0, EventOpened, 1, exposed, false, ""), ev(5, EventRetired, 1, exposed, false, ""), ev(6, EventResolved, 1, exposed, false, "fixed_version")},
			"1: 0 to 5 retired exposed high first by machine"},
		{"machine deleted", []FindingEvent{ev(0, EventOpened, 1, exposed, false, ""), ev(5, EventMachineRemoved, 1, exposed, false, "")},
			"1: 0 to 5 machine_removed exposed high first by machine"},
		{"opens under an exception: no empty span before it", []FindingEvent{ev(0, EventOpened, 1, exposed, false, ""), ev(0, EventAccepted, 1, exposed, true, "r")},
			"1: 0 to ... exposed high accepted first by machine"},
		{"worse and out of its exception at once", []FindingEvent{ev(0, EventOpened, 1, unknown, false, ""), ev(1, EventAccepted, 1, unknown, true, "r"),
			ev(3, EventChanged, 1, exposed, true, ""), ev(3, EventAcceptanceEnded, 1, exposed, false, "worse")},
			"1: 0 to 1 changed affected_exposure_unknown high first by machine\n1: 1 to 3 changed affected_exposure_unknown high accepted\n1: 3 to ... exposed high"},
		{"the end of an exception of a closed finding opens nothing", []FindingEvent{ev(0, EventOpened, 1, exposed, false, ""), ev(1, EventAccepted, 1, exposed, true, "r"),
			ev(3, EventResolved, 1, exposed, false, "fixed_version"), func() FindingEvent {
				e := ev(3, EventAcceptanceEnded, 1, exposed, false, "closed")
				e.After.State = FindingResolved
				return e
			}()}, "1: 0 to 1 changed exposed high first by machine\n1: 1 to 3 fixed_version exposed high accepted"},
		{"work is no change of the finding", []FindingEvent{ev(0, EventOpened, 1, exposed, false, ""), ev(1, EventWork, 1, exposed, true, ""), ev(2, EventNotFixed, 1, exposed, true, ""),
			ev(3, EventAcceptanceExtended, 1, exposed, true, "")}, "1: 0 to ... exposed high first by machine"},
		{"an exception runs out in the moment of the fix", []FindingEvent{ev(0, EventOpened, 1, exposed, false, ""), ev(1, EventAccepted, 1, exposed, true, "r"),
			ev(3, EventAcceptanceEnded, 1, exposed, false, "expired"), ev(3, EventResolved, 1, exposed, false, "fixed_version")},
			"1: 0 to 1 changed exposed high first by machine\n1: 1 to 3 fixed_version exposed high accepted"},
		{"the clock jumped back", []FindingEvent{ev(5, EventOpened, 1, exposed, false, ""), ev(3, EventChanged, 1, unknown, false, ""), ev(4, EventResolved, 1, unknown, false, "")}, ""},
	} {
		if got := spansText(RebuildSpans(tc.events)); got != tc.want {
			t.Errorf("%s:\ngot\n%s\nwant\n%s", tc.name, got, tc.want)
		}
	}
	for e, want := range map[SpanEnd][2]bool{"": {false, false}, SpanChanged: {false, false}, SpanRetired: {true, false}, SpanMachineRemoved: {true, false},
		SpanEnd(ResolvedFixedVersion): {true, true}, SpanEnd(ResolvedBanner): {true, true}} {
		if e.Closes() != want[0] || e.Fixed() != want[1] {
			t.Errorf("%q closes %v and fixes %v, want %v", e, e.Closes(), e.Fixed(), want)
		}
	}
}

// TestSpansFollowAnyHistory runs many random histories through the life cycle
// and checks what every question about the past relies on.
func TestSpansFollowAnyHistory(t *testing.T) {
	verdicts := []model.Verdict{model.VerdictExposed, model.VerdictAffectedExposureUnknown, model.VerdictAffectedNotExposed, model.VerdictPotential,
		model.VerdictNotAffected, model.VerdictNotApplicable}
	seen := map[EventKind]int{}
	for seed := range uint64(3000) {
		rnd := rand.New(rand.NewPCG(seed, 7))
		now := t0
		current := map[string]Finding{}
		var events []FindingEvent
		apply := func(c FindingChange) {
			current[det] = c.Finding
			events = append(events, c.Events...)
		}
		for range 3 + rnd.IntN(25) {
			if rnd.IntN(6) > 0 { // sometimes two things happen in one moment
				now = now.Add(time.Duration(rnd.IntN(100)) * time.Hour)
			}
			f, exists := current[det]
			switch rnd.IntN(8) {
			case 0: // a person accepts the risk
				if exists && f.State == FindingOpen && f.ExceptionID == "" {
					apply(CoverFinding(f, Exception{ID: "x", Kind: ExceptionKinds()[rnd.IntN(2)], ExpiresAt: now.Add(time.Duration(1+rnd.IntN(300)) * time.Hour)}, Actor{}, now))
				}
			case 1: // and takes it back, or the console notes its end
				if exists && f.ExceptionID != "" {
					at, reason := now, EndRevoked
					if !f.AcceptedUntil.After(now) {
						at, reason = f.AcceptedUntil, EndExpired
					}
					apply(LeaveException(f, reason, Actor{}, at))
				}
			default:
				s := ScanStamp{ScanID: "s", At: now, Compare: vercmp.Compare, Content: func(string) (ContentEntry, bool) { return ContentEntry{}, rnd.IntN(10) > 0 }}
				var res []DetectionResult
				switch n := rnd.IntN(8); {
				case n == 0:
				case n == 1 && exists && f.Origin == OriginFeed: // the rows are gone from the content
					res = []DetectionResult{{DetectionID: det, Reason: "no row", Gone: true}}
				default:
					res = evaluated(result(verdicts[rnd.IntN(len(verdicts))], model.Levels()[rnd.IntN(3)], "1.0"))
					res[0].Origin = []Origin{OriginDetection, OriginFeed}[rnd.IntN(2)]
				}
				for _, c := range ApplyScan(machine, current, MachineResult{State: TargetCompleted, Results: res}, s, NewID) {
					apply(c)
				}
			}
		}
		for i, e := range events {
			seen[e.Kind]++
			if i > 0 && e.At.Before(events[i-1].At) {
				t.Fatalf("seed %d: event %d happened before the one before it", seed, i)
			}
		}
		spans := RebuildSpans(events)
		f, exists := current[det]
		if !exists {
			if len(spans) != 0 {
				t.Fatalf("seed %d: spans without a finding", seed)
			}
			continue
		}
		fail := func(format string, args ...any) {
			t.Helper()
			t.Fatalf("seed %d: %s\n%s\nfinding %+v", seed, fmt.Sprintf(format, args...), spansText(spans), f)
		}
		for i, s := range spans {
			last := i == len(spans)-1
			if s.EndAt.IsZero() != (last && f.State == FindingOpen) {
				fail("span %d is open and must not be, or the other way round", i)
			}
			if !s.EndAt.IsZero() && !s.EndAt.After(s.StartAt) {
				fail("span %d has no length", i)
			}
			if i == 0 {
				continue
			}
			p := spans[i-1]
			switch {
			case s.StartAt.Before(p.EndAt):
				fail("spans %d and %d overlap", i-1, i)
			case s.Episode == p.Episode && (!s.StartAt.Equal(p.EndAt) || p.EndReason != SpanChanged || s.First() || !s.EpisodeAt.Equal(p.EpisodeAt) || s.Cause != p.Cause):
				fail("episode %d has a hole at span %d", s.Episode, i)
			case s.Episode != p.Episode && (!p.EndReason.Closes() || !s.First() || s.Episode < p.Episode):
				fail("the episode changes at span %d without an end", i)
			}
		}
		if f.State == FindingOpen {
			s := spans[len(spans)-1]
			if s.Verdict != f.Verdict || s.Priority != f.Priority || s.Accepted != (f.ExceptionID != "") || s.FalseAlarm != (f.ExceptionKind == ExceptionFalseAlarm) || s.Origin != f.Origin || s.Episode != f.Episode() {
				fail("the open span is not the finding")
			}
			if !s.EpisodeAt.Equal(f.OpenedAt) {
				fail("the episode did not begin when the finding says")
			}
		}
	}
	for _, k := range []EventKind{EventOpened, EventChanged, EventResolved, EventReopened, EventRetired, EventAccepted, EventAcceptanceEnded} {
		if seen[k] < 200 {
			t.Errorf("the random histories have only %d events %s", seen[k], k)
		}
	}
}

func TestSnapshotFollowsTime(t *testing.T) {
	f := covered(stored(FindingOpen, model.VerdictExposed, model.LevelHigh), ExceptionAcceptedRisk, t1)
	if !f.Snapshot(t1.Add(-time.Second)).Accepted || f.Snapshot(t1).Accepted {
		t.Error("the snapshot does not follow the end of the exception")
	}
	f.Reopened = 2
	if got := f.Snapshot(t1); got.Episode != 3 || !reflect.DeepEqual(got.State, FindingOpen) {
		t.Errorf("got %+v", got)
	}
}
