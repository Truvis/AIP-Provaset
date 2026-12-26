package engine

import (
	"maps"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// TestSilentMachineInTheConsole: the whole way of a machine that says nothing any
// more, from the time limit of the scanner to the finding that stays open. It
// takes the fifteen seconds of that limit.
func TestSilentMachineInTheConsole(t *testing.T) {
	if testing.Short() {
		t.Skip("takes 15 s")
	}
	r := newRealBench(t)
	srv := serveSSH(t, hostKey(t))
	srv.change(func() {
		srv.authorized = publicKey(t, r.key)
		srv.files = map[string]string{
			"/etc/os-release":      "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nID=debian\nVERSION_ID=\"12\"\n",
			"/var/lib/dpkg/status": "Package: libc6\nStatus: install ok installed\nArchitecture: amd64\nSource: glibc\nVersion: 2.36-9\n\n",
		}
	})
	m := r.ssh("db-01", srv.addr, r.key)
	r.approve(m)
	if x := r.one(m); x.State != core.TargetCompleted || x.Counts.Exposed != 1 {
		t.Fatalf("the first scan: %+v", x)
	}
	const id = "CVE-2023-4911"
	srv.change(func() {
		srv.files = maps.Clone(srv.files)
		srv.files["/var/lib/dpkg/status"] = strings.ReplaceAll(srv.files["/var/lib/dpkg/status"], "2.36-9", "2.36-9+deb12u3")
	})
	good := r.read(m).LastGoodScanAt
	r.wait(time.Hour)
	srv.change(func() { srv.silent = true })
	x := r.one(m)
	if x.State != core.TargetFailed || x.ErrorKind != core.ErrorTimeout || !strings.HasPrefix(x.Error, "The connection was lost while the machine was being read: it no longer answered.") {
		t.Errorf("%s, %s, %q", x.State, x.ErrorKind, x.Error)
	}
	if now, f := r.read(m), r.findings(m)[id]; !now.LastGoodScanAt.Equal(good) || f.State != core.FindingOpen || f.Verdict != model.VerdictExposed || f.UncheckedSince.IsZero() {
		t.Errorf("last good scan %s, the finding: %+v", now.LastGoodScanAt, f)
	}
}
