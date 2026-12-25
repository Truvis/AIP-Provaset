package scan

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"

	"provaset/internal/model"
)

// TestUnread: an access check asks for more than a scan does. What it could
// not read counts only when the scan of the same host stumbles over it too.
func TestUnread(t *testing.T) {
	large := "x = " + strings.Repeat("a", 2<<20) // too large to be read
	set := contentSet(t,
		detection(t, "PROVASET-TEST-0001", withKV("/etc/demo.conf", "equals")),
		detection(t, "PROVASET-TEST-0002", withKV("/etc/absent.conf", "equals"), forPackage("absent")),
		detection(t, "PROVASET-TEST-0003"))
	for name, tt := range map[string]struct {
		files            map[string]string
		needed, affected []string
		more             int // facts that only the access check stumbles over
	}{
		"everything is read":      {map[string]string{"etc/demo.conf": "a = b", "etc/absent.conf": "a = b"}, nil, nil, 0},
		"one that matters":        {map[string]string{"etc/demo.conf": large, "etc/absent.conf": "a = b"}, []string{"kv./etc/demo.conf"}, []string{"PROVASET-TEST-0001"}, 0},
		"one that does not":       {map[string]string{"etc/demo.conf": "a = b", "etc/absent.conf": large}, nil, nil, 1},
		"both":                    {map[string]string{"etc/demo.conf": large, "etc/absent.conf": large}, []string{"kv./etc/demo.conf"}, []string{"PROVASET-TEST-0001"}, 1},
		"the list of packages":    {map[string]string{statusFile: "-> /nowhere/else", "etc/demo.conf": large}, []string{"pkg"}, []string{"PROVASET-TEST-0001", "PROVASET-TEST-0002", "PROVASET-TEST-0003"}, 1},
		"the distribution itself": {map[string]string{"etc/os-release": "-> /nowhere"}, []string{"os"}, []string{"PROVASET-TEST-0001", "PROVASET-TEST-0003"}, 0}, // the package of the other one is not installed
	} {
		t.Run(name, func(t *testing.T) {
			files := map[string]string{"etc/os-release": debian12, statusFile: dpkg([3]string{"demo", "1.0-1", ""})}
			for k, v := range tt.files {
				files[k] = v
			}
			const target = "ssh://u@host"
			l := &lab{t: t, hosts: map[string]*fakeHost{target: {files: files}}}
			facts, err := Facts(context.Background(), target, set.Detections, Options{openTransport: l.open})
			if err != nil {
				t.Fatal(err)
			}
			needed, affected := Unread(context.Background(), set.Detections, facts, false)
			if !slices.Equal(needed, tt.needed) || !slices.Equal(affected, tt.affected) {
				t.Errorf("needed %q, affected %q\nwant   %q, affected %q", needed, affected, tt.needed, tt.affected)
			}
			if n := len(facts.Unknown) - len(needed); n != tt.more {
				t.Errorf("%d facts are unknown and not needed, want %d: %v", n, tt.more, facts.Unknown)
			}
			rep := run(t, set, l, []string{target})
			var inScan []string
			for _, u := range rep.Targets[0].Unknown {
				inScan = append(inScan, u.Path)
			}
			slices.Sort(inScan)
			if !slices.Equal(inScan, needed) {
				t.Errorf("the scan could not read %q, and the check says %q", inScan, needed)
			}
		})
	}
	if needed, affected := Unread(context.Background(), set.Detections, &model.Facts{}, false); needed != nil || affected != nil {
		t.Errorf("nothing is unknown: %v, %v", needed, affected)
	}
}

// TestOnStep: whoever watches sees the steps in their order, and no step of a
// host that could not be reached.
func TestOnStep(t *testing.T) {
	set := contentSet(t, detection(t, "PROVASET-TEST-0001"))
	good := &fakeHost{files: map[string]string{"etc/os-release": debian12, statusFile: dpkg([3]string{"demo", "1.0-1", ""})}}
	l := &lab{hosts: map[string]*fakeHost{
		"ssh://u@good": good, "ssh://u@gone": {openErr: fmt.Errorf("connection refused")}, "ssh://u@blind": {files: map[string]string{"etc/hostname": "x"}},
	}}
	var mu sync.Mutex
	got := map[string][]Step{}
	run(t, set, l, []string{"ssh://u@good", "ssh://u@gone", "ssh://u@blind"}, func(o *Options) {
		o.OnStep = func(target string, s Step) {
			mu.Lock()
			defer mu.Unlock()
			got[target] = append(got[target], s)
		}
	})
	if _, err := Facts(context.Background(), "ssh://u@good", set.Detections, Options{openTransport: l.open, OnStep: func(_ string, s Step) { got["facts"] = append(got["facts"], s) }}); err != nil || !slices.Equal(got["facts"], []Step{StepRead}) {
		t.Errorf("the steps of reading facts are %v, %v", got["facts"], err)
	}
	if !slices.Equal(got["ssh://u@good"], []Step{StepRead, StepCheck}) || !slices.Equal(got["ssh://u@blind"], []Step{StepRead}) || len(got["ssh://u@gone"]) != 0 {
		t.Errorf("the steps are %v", got)
	}
}
