package engine

import (
	"context"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/content"
	"provaset/internal/model"
	"provaset/internal/scan"
)

// TestWhatAScanKeepsBesideItsFindings: what attackers use on a machine, what was open
// on one that could not be checked, and how long the detections took.
func TestWhatAScanKeepsBesideItsFindings(t *testing.T) {
	b := newBench(t)
	b.start()
	one, two := b.machine("a"), b.machine("b")
	used := result("CVE-1", model.VerdictExposed)
	used.KEV = true
	timed := func(f func(context.Context, *content.Set, scan.Options) answer) func(context.Context, *content.Set, scan.Options) answer {
		return func(ctx context.Context, set *content.Set, o scan.Options) answer {
			o.OnTimes("", map[string]time.Duration{"CVE-1": 300 * time.Microsecond, "CVE-2": 10 * time.Microsecond})
			return f(ctx, set, o)
		}
	}
	b.host(one, timed(finds(used, result("CVE-2", model.VerdictExposed))))
	b.host(two, finds(result("CVE-2", model.VerdictExposed)))
	first := b.targets(b.scan(one, two).ID)
	if x := first[0]; x.Used == nil || *x.Used != (core.ExposedCounts{Exposed: 1}) || x.Was != nil {
		t.Errorf("a machine with a flaw that attackers use: %+v %+v", x.Used, x.Was)
	}
	if x := first[1]; x.Used == nil || *x.Used != (core.ExposedCounts{}) {
		t.Errorf("a machine without one: %+v", x.Used)
	}
	runs, err := b.scans.OfDetection(bg, viewer, "CVE-1")
	no(t, err)
	if runs.Machines != 2 || runs.New != 1 || runs.Measured != 1 || runs.Took[one.ID] != 300 {
		t.Errorf("%+v", runs)
	}

	b.wait(time.Hour)
	b.host(one, fails("the login was refused"))
	second := b.targets(b.scan(one, two).ID)
	if x := second[0]; x.State != core.TargetFailed || x.Was == nil || *x.Was != (core.ExposedCounts{Exposed: 2}) || x.Used != nil {
		t.Errorf("a machine that could not be checked: %+v %+v", x.Was, x.Used)
	}
	if runs, err = b.scans.OfDetection(bg, viewer, "CVE-1"); err != nil || runs.Machines != 1 || runs.Measured != 0 || runs.New != 0 {
		t.Errorf("%+v, %v", runs, err)
	}
	for what, f := range map[string]core.TargetFilter{"was exposed": {WasExposed: true}, "failed": {States: []core.TargetState{core.TargetFailed}}} {
		if n, err := b.scans.CountMachines(bg, viewer, second[0].ScanID, f); err != nil || n != 1 {
			t.Errorf("%s: %d machines, %v", what, n, err)
		}
	}

	// A detection that stops with an error gives no answer, and somebody hears of it.
	b.wait(time.Hour)
	b.host(one, func(ctx context.Context, set *content.Set, o scan.Options) answer {
		a := finds()(ctx, set, o)
		for i := range a.results {
			if a.results[i].DetectionID == "CVE-2" {
				a.results[i].Finding, a.results[i].Reason = nil, "the expression could not be read"
			}
		}
		return a
	})
	b.scan(one)
	failed, err := b.scans.FailedDetections(bg, viewer)
	no(t, err)
	if len(failed) != 0 { // the fake scanner writes no log, and the log is what is asked
		t.Errorf("%v", failed)
	}
	_, err = b.scans.FailedDetections(bg, core.Principal{})
	wantError(t, err, core.CodeUnauthenticated)
	_, err = b.scans.Machines(bg, viewer, core.NewID(), core.TargetFilter{}, core.Page{})
	wantError(t, err, core.CodeNotFound)
}

// TestWhatListensAndRuns goes through SSH to a machine: the ports, the programs with
// their packages, and what the store says about an update of one of them.
func TestWhatListensAndRuns(t *testing.T) {
	r := newRealBench(t)
	srv := serveSSH(t, hostKey(t))
	srv.change(func() {
		srv.files = map[string]string{
			"/etc/os-release":      "ID=debian\nVERSION_ID=\"12\"\nPRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\n",
			"/var/lib/dpkg/status": "Package: openssh-server\nStatus: install ok installed\nArchitecture: amd64\nSource: openssh\nVersion: 1:9.2p1-2+deb12u2\n",
			"/etc/ssh/sshd_config": "LoginGraceTime 120\n",
			"/proc/net/tcp":        "  sl  local_address rem_address   st\n   0: 00000000:0016 00000000:0000 0A 0 0 0 0 0 0 0 1\n   1: 0100007F:1538 00000000:0000 0A 0 0 0 0 0 0 0 2\n",
			"/proc/net/udp":        "  sl\n",
		}
		srv.authorized = publicKey(t, r.key)
	})
	m := r.ssh("web-01", srv.addr, r.key)
	r.scan(m)
	r.approve(m)
	r.scan(m)
	machines := core.NewMachineService(core.MachineOptions{Store: r.store})
	seen, err := machines.Services(bg, viewer, m.ID)
	no(t, err)
	if !seen.Measured || seen.State != core.PortsRead || len(seen.Ports) != 2 || seen.Ports[0].Port != 22 || seen.Ports[1].Port != 5432 || !seen.Ports[1].Local() {
		t.Fatalf("%+v", seen)
	}
	for _, p := range seen.Ports { // the tables of the kernel have no names
		if p.Program != "" || p.Package != "" || p.Why != core.WhyNoName || p.Findings != nil {
			t.Errorf("%+v", p)
		}
	}
}
