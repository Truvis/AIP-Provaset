package engine

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// labImages are two images of lab/fixtures: an OpenSSH server that has
// CVE-2024-6387, and the same one with the fix. The variable names them,
// separated by a comma, for example
//
//	PROVASET_CONSOLE_LAB=provaset-lab/ssh-vuln:lab,provaset-lab/ssh-fixed:lab go test ./internal/console/engine -run TestLab -v
const labImages = "PROVASET_CONSOLE_LAB"

type labNet struct {
	t      *testing.T
	name   string
	prefix string // "172.30.77."
}

func (l *labNet) docker(args ...string) string {
	l.t.Helper()
	out, err := exec.Command("docker", args...).CombinedOutput()
	if err != nil {
		l.t.Fatalf("docker %s: %v: %s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

// host starts a container at an address, with the account and the key that
// "Add a machine" asks for. keys is a directory with host keys to use, or "".
func (l *labNet) host(image, name, ip, public, keys string) string {
	l.t.Helper()
	full := l.name + "-" + name
	l.docker("create", "--name", full, "--network", l.name, "--ip", ip, image)
	l.t.Cleanup(func() { exec.Command("docker", "rm", "-f", full).Run() })
	if keys != "" {
		l.docker("cp", keys+"/.", full+":/etc/ssh/")
	}
	l.docker("start", full)
	script := `useradd --create-home --shell /bin/sh provaset &&
		install -d -m 700 -o provaset -g provaset /home/provaset/.ssh &&
		echo "restrict ` + public + `" > /home/provaset/.ssh/authorized_keys &&
		chown provaset: /home/provaset/.ssh/authorized_keys && chmod 600 /home/provaset/.ssh/authorized_keys`
	l.docker("exec", full, "sh", "-c", script)
	for range 100 {
		if exec.Command("docker", "exec", full, "sh", "-c", "ss -H -lnt | grep -q ':22 '").Run() == nil {
			return full
		}
		time.Sleep(100 * time.Millisecond)
	}
	l.t.Fatalf("sshd of %s does not run", full)
	return ""
}

// TestLab scans two real machines over SSH with the real scanner, the signed
// sample content and the real services for keys and host keys, and follows one
// of them as it is repaired, switched off and replaced.
func TestLab(t *testing.T) {
	images := strings.Split(os.Getenv(labImages), ",")
	if len(images) != 2 {
		t.Skip(labImages + " does not name two images")
	}
	l := &labNet{t: t, name: "provaset-engine-" + core.NewID()[:8], prefix: "172.30.77."}
	l.docker("network", "create", "--subnet", l.prefix+"0/24", l.name)
	t.Cleanup(func() { exec.Command("docker", "network", "rm", l.name).Run() })
	r := newRealBench(t, l.prefix+"0/24")
	r.engine.opts.connect = 5 * time.Second

	first := l.host(images[0], "vulnerable", l.prefix+"10", r.key.PublicKey, "")
	l.host(images[1], "fixed", l.prefix+"11", r.key.PublicKey, "")
	vulnerable, fixed := r.ssh("vulnerable", l.prefix+"10:22", r.key), r.ssh("fixed", l.prefix+"11:22", r.key)

	// Nobody has approved a host key: no login.
	s := r.scan(vulnerable, fixed)
	if s.State != core.ScanFailed || s.MachinesFailed != 2 {
		t.Errorf("before the approval: %+v", s)
	}
	if logs := l.docker("logs", first); strings.Contains(logs, "Accepted") || strings.Contains(logs, "provaset") {
		t.Errorf("the machine heard of the account before its host key was approved:\n%s", logs)
	}
	r.approve(vulnerable)
	r.approve(fixed)
	want := l.docker("exec", first, "ssh-keygen", "-l", "-f", "/etc/ssh/ssh_host_ed25519_key.pub")
	if keys, err := r.hostKeys.List(bg, viewer, vulnerable.ID); err != nil || len(keys) != 1 || !strings.Contains(want, keys[0].Fingerprint) {
		t.Errorf("the console shows %+v, the machine itself %s, %v", keys, want, err)
	}

	for _, m := range []core.Machine{vulnerable, fixed} {
		res, err := r.engine.CheckAccess(bg, r.read(m))
		if err != nil || res.Error != "" || res.FactsSummary == nil || res.FactsSummary.OS.VersionID != "12" || res.FactsSummary.Packages == 0 {
			t.Fatalf("the access check of %s: %+v, %v", m.Name, res, err)
		}
		t.Logf("%s: %d packages, facts %v, unknown %v, needed %v, affected %v", m.Name, res.FactsSummary.Packages, res.FactsSummary.Facts, res.Unknown, res.Needed, res.Affected)
	}
	r.wait(time.Minute)
	s = r.scan(vulnerable, fixed)
	if s.State != core.ScanCompleted {
		t.Fatalf("the first scan: %+v\n%+v", s, r.targets(s.ID))
	}
	const cve = "CVE-2024-6387"
	f := r.findings(vulnerable)[cve]
	if f.Verdict != model.VerdictExposed || f.Status != core.FindingOpen || f.InstalledVersion != "1:9.2p1-2+deb12u2" || f.FixedVersion != "1:9.2p1-2+deb12u3" || f.Fix.Package != "openssh" {
		t.Errorf("the vulnerable machine: %+v", f)
	}
	if _, there := r.findings(fixed)[cve]; there {
		t.Error("the fixed machine has the finding")
	}
	detail := ask(r.bench, func(rd core.Reader) (*model.Finding, error) { return rd.FindingResult(bg, f.ID) })
	if len(detail.Evidence) == 0 || detail.MatchedRow == nil || detail.MatchedRow.Source.URL == "" {
		t.Errorf("the finding has no chain: %+v", detail)
	}
	if m := r.read(vulnerable); !strings.HasPrefix(m.OS, "Debian GNU/Linux 12") || m.NextStep() != core.StepDone {
		t.Errorf("the machine: %+v", m)
	}

	// The machine is repaired: the same host keys, the fixed package.
	keys := t.TempDir()
	for _, kind := range []string{"ed25519", "rsa", "ecdsa"} {
		for _, end := range []string{"", ".pub"} {
			l.docker("cp", first+":/etc/ssh/ssh_host_"+kind+"_key"+end, filepath.Join(keys, "ssh_host_"+kind+"_key"+end))
		}
	}
	l.docker("rm", "-f", first)
	second := l.host(images[1], "repaired", l.prefix+"10", r.key.PublicKey, keys)
	r.wait(time.Hour)
	if s = r.scan(vulnerable); s.State != core.ScanCompleted {
		t.Fatalf("after the repair: %+v", r.targets(s.ID))
	}
	if f = r.findings(vulnerable)[cve]; f.Status != core.FindingResolved || f.Resolution != core.ResolvedFixedVersion {
		t.Errorf("after the repair: %+v", f)
	}
	// Another build with the old package comes back at the same place.
	l.docker("rm", "-f", second)
	third := l.host(images[0], "back", l.prefix+"10", r.key.PublicKey, keys)
	r.wait(time.Hour)
	r.scan(vulnerable)
	if f = r.findings(vulnerable)[cve]; f.Status != core.FindingOpen || f.Reopened != 1 {
		t.Errorf("the old package is back: %+v", f)
	}

	// Switched off: the finding stays open, and the machine says why nothing is
	// known.
	l.docker("stop", "-t", "1", third)
	r.wait(time.Hour)
	x := r.one(vulnerable)
	if x.State != core.TargetFailed || x.ErrorKind != core.ErrorUnreachable {
		t.Errorf("switched off: %+v", x)
	}
	if f = r.findings(vulnerable)[cve]; f.Status != core.FindingOpen || f.LastSeenAt.Equal(r.time()) {
		t.Errorf("switched off: %+v", f)
	}
	if m := r.read(vulnerable); m.LastError == "" || m.Access.Level != core.AccessNone {
		t.Errorf("switched off: %+v", m)
	}

	// Another machine at the same address: no login, and an alert.
	l.docker("rm", "-f", third)
	r.notices.take()
	fourth := l.host(images[1], "impostor", l.prefix+"10", r.key.PublicKey, "")
	r.wait(time.Hour)
	if x = r.one(vulnerable); x.ErrorKind != core.ErrorHostKey {
		t.Errorf("another host key: %+v", x)
	}
	if logs := l.docker("logs", fourth); strings.Contains(logs, "Accepted") {
		t.Errorf("somebody logged in to a machine with a wrong host key:\n%s", logs)
	}
	if f = r.findings(vulnerable)[cve]; f.Status != core.FindingOpen {
		t.Errorf("a machine with a wrong host key closed the finding: %+v", f)
	}
	if r.read(vulnerable).HostKey != core.HostKeyChanged {
		t.Error("the changed key does not wait for a decision")
	}
	if n := strings.Join(r.notices.take(), "\n"); !strings.Contains(n, "host_key.changed") {
		t.Errorf("notices:\n%s", n)
	}
	t.Logf("history: %s", r.history(f))
}
