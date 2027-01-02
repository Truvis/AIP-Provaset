package core

import (
	"net/url"
	"reflect"
	"testing"
	"time"
)

func TestScanFilterRoundTrip(t *testing.T) {
	f := ScanFilter{Kind: KindScan, States: []ScanState{ScanFailed, ScanInterrupted}, Trigger: TriggerAPI, MachineID: "m", ScheduleID: "s", Query: "100% _", Since: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), NotAll: true}
	r := reflect.ValueOf(f)
	for i := range r.NumField() {
		if name := r.Type().Field(i).Name; r.Field(i).IsZero() && name != "State" { // one state is one of States
			t.Errorf("%s is not covered by this test", name)
		}
	}
	q, err := url.ParseQuery(EncodeScanFilter(f).Encode())
	if err != nil {
		t.Fatal(err)
	}
	if got, err := ParseScanFilter(q); err != nil || !reflect.DeepEqual(got, f) {
		t.Errorf("%v\ngot  %+v\nwant %+v", err, got, f)
	}
	if q := EncodeScanFilter(ScanFilter{State: ScanRunning}); q.Get("state") != "running" {
		t.Errorf("one state is %v", q)
	}
	for _, query := range []string{"state=done", "trigger=cron", "since=soon", "status=failed", "kind=report"} {
		q, _ := url.ParseQuery(query)
		if _, err := ParseScanFilter(q); err == nil {
			t.Errorf("%s is no filter", query)
		}
	}
}

func TestStandardMachineFilters(t *testing.T) {
	list := StandardFilters(FilterMachines)
	for _, f := range list {
		if err := f.Check(); err != nil || f.ID != "" || f.Page != FilterMachines {
			t.Errorf("%s: %v", f.Name, err)
		}
	}
	if len(list) != 7 {
		t.Errorf("%d standard filters", len(list))
	}
}

func TestOldProgramsText(t *testing.T) {
	sshd, kernel := OldProgram{Name: "sshd", Unit: "ssh.service"}, OldProgram{Name: KernelProgram, Unit: "6.1.0-13-amd64"}
	for want, list := range map[string][]OldProgram{
		"": nil,
		"An update waits for a restart: sshd (ssh.service) runs since before it.":                                                                                                                  {sshd, sshd},
		"An update waits for a restart: nginx runs since before it.":                                                                                                                               {{Name: "nginx"}},
		"An update waits for a restart: the kernel 6.1.0-13-amd64 and sshd (ssh.service) run since before it.":                                                                                     {kernel, sshd},
		"An update waits for a restart: the kernel 6.1.0-13-amd64, sshd (ssh.service), a and 2 more run since before it.":                                                                          {kernel, sshd, {Name: "a"}, {Name: "b"}, {Name: "c"}},
		"No package of it is installed any more, and it still runs: sshd. It has the old code until it is stopped.":                                                                                {{Name: "sshd", Removed: true}},
		"An update waits for a restart: nginx runs since before it. No package of them is installed any more, and they still run: sshd and vsftpd. They have the old code until they are stopped.": {{Name: "nginx"}, {Name: "sshd", Removed: true}, {Name: "vsftpd", Removed: true}},
		"An update waits for a restart: a[U+202E] runs since before it.":                                                                                                                           {{Name: "a\u202e"}},
	} {
		if got := OldProgramsText(list); got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
}

func TestScopeOf(t *testing.T) {
	a, b := Machine{Name: "a"}, Machine{Name: "b"}
	for _, tc := range []struct {
		in   NewScan
		list []Machine
		want ScanScope
	}{
		{NewScan{All: true}, []Machine{a, b}, ScanScope{All: true}},
		{NewScan{Tags: []string{"web"}}, []Machine{a, b}, ScanScope{Tags: []string{"web"}}},
		{NewScan{MachineIDs: []string{"1"}}, []Machine{a}, ScanScope{Machine: "a"}},
		{NewScan{MachineIDs: []string{"1"}}, nil, ScanScope{}},
	} {
		if got := ScopeOf(tc.in, tc.list); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%+v: %+v, want %+v", tc.in, got, tc.want)
		}
	}
}

func TestMachineAddress(t *testing.T) {
	for target, want := range map[string]string{
		"ssh://provaset@10.20.1.15:22": "10.20.1.15", "ssh://provaset@10.20.1.15:2222": "10.20.1.15:2222", "ssh://a@b@web-01:22": "web-01",
		"ssh://provaset@[fd00::1]:22": "[fd00::1]", "https://shop.example.com": "https://shop.example.com", "rootfs:/mnt/image": "/mnt/image",
	} {
		if got := (Machine{Target: target}).Address(); got != want {
			t.Errorf("%s: %q, want %q", target, got, want)
		}
	}
}
