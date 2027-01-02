package core

import (
	"fmt"
	"reflect"
	"slices"
	"testing"
	"time"

	"provaset/internal/model"
)

func TestNextAccess(t *testing.T) {
	good := AccessState{Level: AccessFull, Facts: []string{"os", "pkg", "sshd", "nginx", "kv"}, Since: t0}
	with := func(s AccessState, f func(*AccessState)) AccessState { f(&s); return s }
	reduced := with(good, func(s *AccessState) { s.Level, s.Unknown = AccessReduced, []string{"listeners", "nginx"} })
	lost := with(good, func(s *AccessState) { s.Level, s.Unknown, s.Lost = AccessReduced, []string{"sshd"}, []string{"sshd"} })
	down := with(good, func(s *AccessState) { s.Level, s.ErrorKind = AccessNone, ErrorUnreachable })
	facts := []string{"os", "pkg", "nginx", "kv"}
	all := append([]string{"sshd"}, facts...)
	for _, tc := range []struct {
		name   string
		prev   AccessState
		read   AccessRead
		level  AccessLevel
		kind   ErrorKind
		lost   []string // of the state
		change AccessChange
		moved  bool // Since is now
	}{
		{"first scan, everything read", AccessState{}, AccessRead{Facts: all}, AccessFull, "", nil, AccessChange{}, true},
		{"first scan, something unreadable is not lost", AccessState{}, AccessRead{Facts: facts, Unknown: []string{"sshd"}}, AccessReduced, "", nil, AccessChange{}, true},
		{"first scan failed", AccessState{}, AccessRead{ErrorKind: ErrorLogin}, AccessNone, ErrorLogin, nil, AccessChange{}, true},
		{"the same again", good, AccessRead{Facts: all}, AccessFull, "", nil, AccessChange{}, false},
		{"read less well, and the scan worked", good, AccessRead{Facts: facts, Unknown: []string{"sshd"}}, AccessReduced, "", []string{"sshd"}, AccessChange{Lost: []string{"sshd"}}, true},
		{"lost stays lost at the next scan", lost, AccessRead{Facts: facts, Unknown: []string{"sshd"}}, AccessReduced, "", []string{"sshd"}, AccessChange{}, false},
		{"one more is lost", lost, AccessRead{Facts: facts, Unknown: []string{"kv./etc/app.conf", "sshd"}}, AccessReduced, "", []string{"kv./etc/app.conf", "sshd"},
			AccessChange{Lost: []string{"kv./etc/app.conf"}}, true},
		{"lost and back", lost, AccessRead{Facts: all}, AccessFull, "", nil, AccessChange{Regained: []string{"sshd"}}, true},
		{"never readable is not lost", reduced, AccessRead{Facts: all, Unknown: []string{"listeners", "nginx"}}, AccessReduced, "", nil, AccessChange{}, false},
		{"a part of what was unreadable before", reduced, AccessRead{Facts: all, Unknown: []string{"listeners", "nginx.version"}}, AccessReduced, "", nil, AccessChange{}, false},
		{"a group that was never read is not lost", good, AccessRead{Facts: all, Unknown: []string{"sysctl.kernel.x"}}, AccessReduced, "", nil, AccessChange{}, true},
		{"the starts of a program that nobody has looked for before", with(good, func(s *AccessState) { s.Facts = append(slices.Clone(s.Facts), "instances", "instances.nginx") }),
			AccessRead{Facts: append(slices.Clone(all), "instances"), Unknown: []string{"instances.sshd.complete"}}, AccessReduced, "", nil, AccessChange{}, true},
		{"the starts of a program that were known before", with(good, func(s *AccessState) { s.Facts = append(slices.Clone(s.Facts), "instances", "instances.sshd") }),
			AccessRead{Facts: append(slices.Clone(all), "instances"), Unknown: []string{"instances.sshd.complete"}}, AccessReduced, "", []string{"instances.sshd.complete"}, AccessChange{Lost: []string{"instances.sshd.complete"}}, true},
		{"login lost", good, AccessRead{ErrorKind: ErrorLogin}, AccessNone, ErrorLogin, nil, AccessChange{LoginLost: true}, true},
		{"still down", down, AccessRead{ErrorKind: ErrorUnreachable}, AccessNone, ErrorUnreachable, nil, AccessChange{}, false},
		{"down for another reason", down, AccessRead{ErrorKind: ErrorHostKey}, AccessNone, ErrorHostKey, nil, AccessChange{}, true},
		{"back, and reads less than before it went", down, AccessRead{Facts: facts, Unknown: []string{"sshd"}}, AccessReduced, "", []string{"sshd"},
			AccessChange{Lost: []string{"sshd"}, LoginBack: true}, true},
	} {
		got, change := NextAccess(tc.prev, tc.read, t1)
		if got.Level != tc.level || got.ErrorKind != tc.kind || !reflect.DeepEqual(got.Lost, tc.lost) || !reflect.DeepEqual(change, tc.change) {
			t.Errorf("%s: %+v with %+v", tc.name, got, change)
		}
		if got.Since.Equal(t1) != tc.moved {
			t.Errorf("%s: since %v", tc.name, got.Since)
		}
		if tc.read.ErrorKind != "" && !reflect.DeepEqual(got.Facts, tc.prev.Facts) {
			t.Errorf("%s: a failed scan forgot what the last good one read", tc.name)
		}
		if change.Any() != !reflect.DeepEqual(tc.change, AccessChange{}) {
			t.Errorf("%s: Any is %v", tc.name, change.Any())
		}
	}
}

func TestAsked(t *testing.T) {
	sources := []AccessSource{{Fact: "os", Read: true}, {Fact: "instances.sshd", Read: true}, {Fact: "instances.nginx"}, {Fact: "kv./etc/x"}}
	want := []string{"instances", "instances.sshd", "instances.nginx"}
	if got := (AccessRead{Facts: []string{"instances"}}).Asked(sources); !slices.Equal(got.Facts, want) || !slices.Equal(got.Asked(sources).Facts, want) {
		t.Errorf("%q", got.Facts)
	}
	if got := (AccessRead{ErrorKind: ErrorLogin}).Asked(sources); got.Facts != nil {
		t.Errorf("a failed scan has read %q", got.Facts)
	}
	check := AccessResult{FactsSummary: &model.FactsSummary{Facts: []string{"instances"}}, Sources: sources}
	if got := check.Read(); !slices.Equal(got.Facts, want) {
		t.Errorf("an access check: %q", got.Facts)
	}
}

func TestReadOf(t *testing.T) {
	tr := &model.TargetReport{FactsSummary: &model.FactsSummary{Facts: []string{"os", "pkg"}},
		Unknown: []model.UnknownFact{{Path: "sshd", Reason: "x"}, {Path: "listeners", Reason: "y"}, {Path: "sshd", Reason: "z"}}}
	if got := ReadOf(tr, ErrorLogin); !reflect.DeepEqual(got, AccessRead{Facts: []string{"os", "pkg"}, Unknown: []string{"listeners", "sshd"}}) {
		t.Errorf("good report: %+v", got)
	}
	tr.Error = "refused"
	if got := ReadOf(tr, ErrorLogin); !reflect.DeepEqual(got, AccessRead{ErrorKind: ErrorLogin}) {
		t.Errorf("failed report: %+v", got)
	}
	if ReadOf(tr, "").ErrorKind != ErrorOther || ReadOf(nil, "").ErrorKind != ErrorOther {
		t.Error("a failure without a known cause must not look like a good scan")
	}
	long := &model.TargetReport{}
	for i := range MaxFactNames + 50 {
		long.Unknown = append(long.Unknown, model.UnknownFact{Path: "kv./etc/" + string(rune('a'+i/26)) + string(rune('a'+i%26))})
	}
	state, _ := NextAccess(AccessState{}, ReadOf(long, ""), time.Now())
	if len(state.Unknown) != MaxFactNames {
		t.Errorf("%d names are kept", len(state.Unknown))
	}
}

func TestMachineNames(t *testing.T) {
	list := func(names ...string) (out []MachineRef) {
		for i, n := range names {
			out = append(out, MachineRef{ID: fmt.Sprint(i), Name: n})
		}
		return out
	}
	for want, names := range map[string][]MachineRef{"": nil, "a": list("a"), "a and b": list("a", "b"), "pay-01": list("pay-01", "pay-01"), "a, b and c": list("a", "b", "a", "c")} {
		if got := machineNames(names); got != want {
			t.Errorf("%v: %q, want %q", names, got, want)
		}
	}
}

func TestSettingInALog(t *testing.T) {
	for id, want := range map[string]string{"m1": "The setting that prevents it holds", "m2": "Setting 2 that prevents it holds", "no-pager": "The setting no-pager that prevents it holds", "": "The condition holds"} {
		e := model.TraceEvent{Event: model.TraceCondition, Result: model.TraceTrue}
		if id != "" {
			e.ID = model.MitigationPrefix + id
		}
		if got, _ := LogText(&e); got != want {
			t.Errorf("%q: %q, want %q", id, got, want)
		}
	}
}
