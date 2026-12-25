package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vscan/internal/content"
	"vscan/internal/model"
	"vscan/schema"
)

func TestUsageErrors(t *testing.T) {
	det := repoFile(t, "content", "detections", "CVE-2024-6387.json")
	cases := []struct {
		args   []string
		stderr string
	}{
		{nil, "usage: vscan <command>"},
		{[]string{"frobnicate"}, "unknown command"},
		{[]string{"help", "frobnicate"}, "unknown command"},
		{[]string{"version", "x"}, "unexpected argument"},
		{[]string{"content"}, "want pull or status"},
		{[]string{"content", "push"}, "unknown subcommand"},
		{[]string{"content", "pull", "--trust", "x", "--state", "y"}, "--source is required"},
		{[]string{"content", "pull", "--source", "x", "--state", "y"}, "--trust is required"},
		{[]string{"content", "pull", "--source", "x", "--trust", "y"}, "--state is required"},
		{[]string{"content", "pull", "--source", "x", "--trust", "y", "--state", "z", "--max-content-age", "30d"}, "want a duration"},
		{[]string{"content", "status"}, "--state is required"},
		{[]string{"lint"}, "at least one detection file"},
		{[]string{"test"}, "at least one detection file"},
		{[]string{"lint", "--strict", det}, "not defined"},
		{[]string{"eval", "--detection", det}, "are required"},
		{[]string{"eval", "--detection", det, "--facts", "x", "y"}, "unexpected argument"},
		{[]string{"facts"}, "exactly one --target"},
		{[]string{"facts", "--target", "local:", "--target", "rootfs:/x"}, "exactly one --target"},
		{[]string{"facts", "--target", "local:", det}, "unexpected argument"},
		{[]string{"facts", "--target", "https://example.com"}, "for probes only"},
		{[]string{"facts", "--target", "ssh://scan@host1"}, "--known-hosts"},
		{[]string{"scan"}, "at least one --target"},
		{[]string{"scan", "local:"}, "unexpected argument"},
		{[]string{"scan", "--target", "local:"}, "exactly one of --content and --state"},
		{[]string{"scan", "--target", "local:", "--content", "a", "--state", "b"}, "exactly one of --content and --state"},
		{[]string{"scan", "--target", "local:", "--state", "b", "--trust", "c"}, "go with --content"},
		{[]string{"scan", "--target", "local:", "--state", "b", "--allow-unsigned"}, "go with --content"},
		{[]string{"scan", "--target", "local:", "--content", "b", "--trust", "c", "--allow-unsigned"}, "exclude each other"},
		{[]string{"scan", "--target", "local:", "--content", "a", "--format", "xml"}, "json or table"},
		{[]string{"scan", "--target", "local:", "--content", "a", "--output", ""}, "needs a file name"},
		{[]string{"scan", "--target", "gopher://x", "--content", "a"}, "invalid target"},
		{[]string{"scan", "--target", "ssh://scan@host1", "--content", "a"}, "--known-hosts"},
		{[]string{"run"}, "--config is required"},
		{[]string{"run", "--config", "/no/such/file"}, "no such file"},
	}
	for _, c := range cases {
		t.Run(strings.Join(c.args, " "), func(t *testing.T) {
			r := vscan(t, c.args...).want(t, model.ExitError, "", c.stderr)
			if r.stdout != "" {
				t.Errorf("an error wrote to standard output: %q", r.stdout)
			}
		})
	}
}

func TestHelp(t *testing.T) {
	vscan(t, "help").want(t, 0, "exit codes:", "")
	vscan(t, "--help").want(t, 0, "usage: vscan <command>", "")
	for name := range commands {
		for _, args := range [][]string{{"help", name}, {name, "--help"}, {name, "-h"}} {
			vscan(t, args...).want(t, 0, "usage: vscan "+name, "")
		}
	}
	vscan(t, "version").want(t, 0, "vscan "+model.EngineVersion+"\n", "")
}

// No command has a flag that takes a secret, and a password typed into a
// target is refused and not repeated.
func TestNoSecretOnTheCommandLine(t *testing.T) {
	for _, name := range []string{"token", "password", "passphrase", "content-token", "ssh-password", "secret"} {
		for _, cmd := range [][]string{{"content", "pull"}, {"scan"}, {"facts"}, {"run"}} {
			r := vscan(t, append(cmd, "--"+name, "hunter2")...).want(t, model.ExitError, "", "not defined")
			if strings.Contains(r.stderr, "hunter2") {
				t.Errorf("%v repeats the value: %s", cmd, r.stderr)
			}
		}
	}
	for _, target := range []string{"ssh://scan:hunter2@host1", "https://scan:hunter2@host1"} {
		r := vscan(t, "scan", "--content", "x", "--known-hosts", "y", "--target", target).want(t, model.ExitError, "", "invalid target")
		if strings.Contains(r.stderr, "hunter2") {
			t.Errorf("the password is repeated: %s", r.stderr)
		}
	}
	c := freshContent(t)
	r := vscan(t, "content", "pull", "--source", "https://scan:hunter2@example.com/content", "--trust", c.trust, "--state", t.TempDir()).
		want(t, model.ExitError, "", "must not carry credentials")
	if strings.Contains(r.stderr, "hunter2") {
		t.Errorf("the password is repeated: %s", r.stderr)
	}
}

func TestLintAndTest(t *testing.T) {
	samples, err := filepath.Glob(repoFile(t, "content", "detections", "*.json"))
	if err != nil || len(samples) == 0 {
		t.Fatal("no samples")
	}
	samples = append(samples, repoFile(t, "examples", "detections", "VSCAN-EXAMPLE-0001.json"))
	vscan(t, append([]string{"lint"}, samples...)...).want(t, 0, "8 of 8 detections pass", "")
	vscan(t, append([]string{"test"}, samples...)...).want(t, 0, ", 0 failed\n", "")

	dir := t.TempDir()
	raw, err := os.ReadFile(repoFile(t, "content", "detections", "CVE-2021-3156.json"))
	if err != nil {
		t.Fatal(err)
	}
	broken := write(t, filepath.Join(dir, "CVE-2021-3156.json"), []byte(strings.Replace(string(raw), `"verdict": "not_applicable"`, `"verdict": "exposed"`, 1)))
	renamed := write(t, filepath.Join(dir, "other.json"), raw)
	garbage := write(t, filepath.Join(dir, "garbage.json"), []byte("{"))
	unsafeProbe := write(t, filepath.Join(dir, "CVE-2021-23017.json"), func() []byte {
		raw, err := os.ReadFile(repoFile(t, "content", "detections", "CVE-2021-23017.json"))
		if err != nil {
			t.Fatal(err)
		}
		return []byte(strings.Replace(string(raw), `"^nginx/([0-9.]+)"`, `"nginx/([0-9.]+"`, 1))
	}())

	vscan(t, "lint", broken).want(t, 1, "[test_failed]", "")
	vscan(t, "test", broken).want(t, 1, "FAIL", "")
	vscan(t, "lint", garbage).want(t, 1, "[parse]", "")
	vscan(t, "test", garbage).want(t, 1, "not a valid detection", "")
	vscan(t, "lint", unsafeProbe).want(t, 1, "[probe_unsafe]", "")
	vscan(t, "lint", renamed).want(t, 0, "the file name must be CVE-2021-3156.json", "")
	// One bad file does not hide the others, and a missing one is an error.
	vscan(t, "lint", garbage, samples[0], filepath.Join(dir, "missing.json")).want(t, 2, samples[0]+": ok", "no such file")
	vscan(t, "test", garbage, samples[0], filepath.Join(dir, "missing.json")).want(t, 2, "11 of 11 tests passed", "no such file")
	big := write(t, filepath.Join(dir, "big.json"), []byte(strings.Repeat(" ", model.MaxDetectionBytes+10)))
	vscan(t, "lint", big).want(t, 1, "the limit is", "")
}

func TestEval(t *testing.T) {
	det := repoFile(t, "content", "detections", "CVE-2024-6387.json")
	facts := func(version string) string {
		return write(t, filepath.Join(t.TempDir(), "facts.json"), []byte(`{"os":{"id":"debian","version_id":"12"},
			"pkg":{"openssh-server":{"version":"`+version+`","source":"openssh","manager":"dpkg"}},
			"unit":{"ssh.service":{"enabled":true,"active":true},"sshd.service":{"enabled":false,"active":false},"ssh.socket":{"enabled":false,"active":false},"sshd.socket":{"enabled":false,"active":false}},
			"proc":{"sshd":{"running":true}},"sshd":{"logingracetime":"120"}}`))
	}
	r := vscan(t, "eval", "--detection", det, "--facts", facts(sshVulnerable)).want(t, 1, `"verdict": "exposed"`, "")
	if err := schema.Validate(schema.FindingRef, []byte(r.stdout)); err != nil {
		t.Errorf("the finding does not validate: %v", err)
	}
	vscan(t, "eval", "--facts", facts(sshFixed), "--detection", det).want(t, 0, `"verdict": "not_affected"`, "")
	bad := write(t, filepath.Join(t.TempDir(), "bad.json"), []byte(`{"pkgs":{}}`))
	vscan(t, "eval", "--detection", det, "--facts", bad).want(t, 2, "", "not a facts document")
	vscan(t, "eval", "--detection", bad, "--facts", facts(sshFixed)).want(t, 2, "", "vscan eval:")
}

func TestContentPullAndStatus(t *testing.T) {
	c := freshContent(t)
	state := filepath.Join(t.TempDir(), "state")
	vscan(t, "content", "status", "--state", state).want(t, model.ExitError, "", "no active content set")

	vscan(t, "content", "pull", "--source", c.dir, "--trust", c.trust, "--state", state).want(t, 0, "content version 3 is active", "")
	r := vscan(t, "content", "status", "--state", state).want(t, 0, `"content_version": 3`, "")
	var st content.State
	if err := json.Unmarshal([]byte(r.stdout), &st); err != nil {
		t.Fatalf("status is not JSON: %v", err)
	}
	if st.Active == nil || st.Active.KeyID != "test-1" || st.Active.Detections != 3 || st.LastAcceptedVersion != 3 {
		t.Errorf("status %+v", st.Active)
	}

	// Verification failures exit 3 and leave the active set alone.
	now := time.Now()
	c.sign(t, 2, now, now.Add(time.Hour), "CVE-2024-6387")
	vscan(t, "content", "pull", "--source", c.dir, "--trust", c.trust, "--state", state).want(t, model.ExitContent, "", "lower than the last accepted")
	write(t, filepath.Join(c.dir, "index.json"), []byte("{}"))
	vscan(t, "content", "pull", "--source", c.dir, "--trust", c.trust, "--state", state).want(t, model.ExitContent, "", "does not verify")
	vscan(t, "content", "pull", "--source", c.dir, "--trust", t.TempDir(), "--state", state).want(t, model.ExitContent, "", "no trusted keys")
	vscan(t, "content", "status", "--state", state).want(t, 0, `"content_version": 3`, "")
	// A source that is not there is a runtime error and not a trust problem.
	vscan(t, "content", "pull", "--source", filepath.Join(t.TempDir(), "gone"), "--trust", c.trust, "--state", state).want(t, model.ExitError, "", "no such file")

	// Stale content is accepted with a warning, or refused with a limit.
	c.sign(t, 4, now.Add(-48*time.Hour), now.Add(-24*time.Hour), "CVE-2024-6387")
	vscan(t, "content", "pull", "--source", c.dir, "--trust", c.trust, "--state", state, "--max-content-age", "24h").want(t, model.ExitContent, "", "expired")
	vscan(t, "content", "pull", "--source", c.dir, "--trust", c.trust, "--state", state).want(t, 0, "content version 4", "warning: the content expired")

	// A damaged state directory is a verification failure too.
	write(t, filepath.Join(state, "state.json"), []byte(`{"format": 1, "last_accepted_version": -1}`))
	vscan(t, "content", "status", "--state", state).want(t, model.ExitContent, "", "damaged")
}

func TestScanExitCodes(t *testing.T) {
	c := freshContent(t)
	vulnerable, fixed := "rootfs:"+rootfs(t, sshVulnerable), "rootfs:"+rootfs(t, sshFixed)
	missing := "rootfs:" + filepath.Join(t.TempDir(), "gone")
	empty := "rootfs:" + t.TempDir()
	cases := []struct {
		name    string
		targets []string
		code    int
		failed  int
	}{
		{"clean", []string{fixed}, 0, 0},
		{"findings", []string{vulnerable}, 1, 0},
		{"findings and a failed target", []string{missing, vulnerable}, 1, 1},
		{"clean and a failed target", []string{fixed, missing}, 2, 1},
		{"an empty mount point is a failed target", []string{empty}, 2, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			args := []string{"scan", "--content", c.dir}
			for _, target := range tc.targets {
				args = append(args, "--target", target)
			}
			r := vscan(t, args...)
			r.want(t, tc.code, "", "")
			if err := schema.Validate(schema.ReportID, []byte(r.stdout)); err != nil {
				t.Fatalf("the report does not validate: %v", err)
			}
			var rep model.Report
			if err := json.Unmarshal([]byte(r.stdout), &rep); err != nil {
				t.Fatal(err)
			}
			if rep.Summary.TargetsFailed != tc.failed || len(rep.Targets) != len(tc.targets) {
				t.Errorf("summary %+v", rep.Summary)
			}
			for i, tr := range rep.Targets {
				if tr.Target != tc.targets[i] {
					t.Errorf("target %d is %s", i, tr.Target)
				}
				if tr.Error != "" && !strings.Contains(r.stderr, "target "+tr.Target+" was not scanned") {
					t.Errorf("stderr does not name the failed target:\n%s", r.stderr)
				}
			}

			table := vscan(t, append(args, "--format", "table")...).want(t, tc.code, "vscan scan report", "")
			for _, tr := range rep.Targets {
				if tr.Error != "" && !strings.Contains(table.stdout, "not scanned: "+tr.Target) {
					t.Errorf("the table does not name the failed target:\n%s", table.stdout)
				}
			}
		})
	}
}

func TestScanContentOptions(t *testing.T) {
	c := freshContent(t)
	target := "rootfs:" + rootfs(t, sshVulnerable)

	// The bare form names two targets. A repeated target is scanned once.
	r := vscan(t, "scan", "--content", c.dir, "--target", target, "rootfs:"+rootfs(t, sshFixed), "--strict", "--target", target).
		want(t, 1, `"strict": true`, "given more than once")
	var rep model.Report
	if err := json.Unmarshal([]byte(r.stdout), &rep); err != nil {
		t.Fatal(err)
	}
	if len(rep.Targets) != 2 || !rep.Content.Verified || rep.Content.KeyID != "test-1" {
		t.Errorf("%d targets, content %+v", len(rep.Targets), rep.Content)
	}
	if f := rep.Targets[0].Findings; len(f) != 1 || f[0].Reviewed {
		t.Errorf("the sample has no reviewer, its finding must say so: %+v", f)
	}
	// Keys that came with the content are no trust decision, and it says so.
	r.want(t, 1, "", "note: the content signature was checked against the keys inside")
	r = vscan(t, "scan", "--content", c.dir, "--trust", c.trust, "--target", target).want(t, 1, `"verified": true`, "")
	if strings.Contains(r.stderr, "note:") {
		t.Errorf("a note with --trust: %s", r.stderr)
	}
	other := t.TempDir()
	pub, _ := testKey("test-2")
	write(t, filepath.Join(other, "test-2.json"), marshal(t, pub))
	vscan(t, "scan", "--content", c.dir, "--trust", other, "--target", target).want(t, model.ExitContent, "", "not trusted")

	// From a state directory.
	state := t.TempDir()
	vscan(t, "scan", "--state", state, "--target", target).want(t, model.ExitError, "", "no active content set")
	vscan(t, "content", "pull", "--source", c.dir, "--trust", c.trust, "--state", state).want(t, 0, "", "")
	vscan(t, "scan", "--state", state, "--target", target).want(t, 1, `"content_version": 3`, "")

	// Expired content: flagged and strict, or refused with a limit.
	now := time.Now()
	c.sign(t, 5, now.Add(-72*time.Hour), now.Add(-time.Hour), "CVE-2024-6387")
	vscan(t, "scan", "--content", c.dir, "--target", target).want(t, 1, `"stale": true`, "past its expiry")
	vscan(t, "scan", "--content", c.dir, "--target", target).want(t, 1, `"strict": true`, "")
	vscan(t, "scan", "--content", c.dir, "--target", target, "--max-content-age", "48h").want(t, model.ExitContent, "", "expired")

	// A detection that fails a check is skipped, named, and does not stop
	// the scan. A tampered index does.
	c = freshContent(t)
	write(t, filepath.Join(c.dir, "detections", "CVE-2021-3156.json"), []byte("{}"))
	vscan(t, "scan", "--content", c.dir, "--target", target).want(t, 1, "size mismatch", "1 detection(s) were skipped")
	write(t, filepath.Join(c.dir, "index.json"), []byte("{}"))
	vscan(t, "scan", "--content", c.dir, "--target", target).want(t, model.ExitContent, "", "does not verify")
	vscan(t, "scan", "--content", c.dir, "--target", target, "--allow-unsigned").want(t, model.ExitContent, "", "does not verify")

	// An unsigned directory needs the development flag, and the report says
	// what it is.
	unsigned := t.TempDir()
	raw, err := os.ReadFile(repoFile(t, "content", "detections", "CVE-2024-6387.json"))
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(unsigned, "detections", "CVE-2024-6387.json"), raw)
	vscan(t, "scan", "--content", unsigned, "--target", target).want(t, model.ExitContent, "", "signature is missing")
	vscan(t, "scan", "--content", unsigned, "--target", target, "--allow-unsigned").want(t, 1, `"verified": false`, "warning: the content in")
	vscan(t, "scan", "--content", unsigned, "--target", target, "--allow-unsigned", "--format", "table").want(t, 1, "NOT VERIFIED", "")

	// Content with nothing usable in it checks nothing, which is not clean.
	write(t, filepath.Join(unsigned, "detections", "CVE-2024-6387.json"), []byte("{}"))
	vscan(t, "scan", "--content", unsigned, "--target", target, "--allow-unsigned").want(t, model.ExitError, `"detections_loaded": 0`, "nothing was checked")
}

func TestScanOutputFile(t *testing.T) {
	c := freshContent(t)
	target := "rootfs:" + rootfs(t, sshVulnerable)
	dir := t.TempDir()
	out := filepath.Join(dir, "report.json")
	write(t, out, []byte("old"))
	r := vscan(t, "scan", "--content", c.dir, "--target", target, "--output", out)
	r.want(t, 1, "", "")
	if r.stdout != "" {
		t.Errorf("standard output is not empty: %q", r.stdout)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if err := schema.Validate(schema.ReportID, data); err != nil {
		t.Errorf("the report file does not validate: %v", err)
	}
	// A link keeps pointing where it did, and no temporary file is left.
	link := filepath.Join(dir, "latest.json")
	if err := os.Symlink("report.json", link); err != nil {
		t.Fatal(err)
	}
	vscan(t, "scan", "--content", c.dir, "--target", target, "--output", link, "--format", "table").want(t, 1, "", "")
	if data, _ = os.ReadFile(out); !strings.HasPrefix(string(data), "vscan scan report") {
		t.Errorf("the file behind the link was not written: %.60q", data)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 2 {
		t.Errorf("files left behind: %v", entries)
	}
	// An output path that cannot be written is found before anything else
	// happens: the content directory in these calls does not exist.
	for bad, want := range map[string]string{
		filepath.Join(dir, "missing", "scan.json"): "missing: no such file or directory",
		dir:                             "is a directory",
		filepath.Join(out, "scan.json"): "not a directory",
	} {
		r := vscan(t, "scan", "--content", filepath.Join(dir, "nothing"), "--target", target, "--output", bad).want(t, 2, "", want)
		if !strings.Contains(r.stderr, "--output: "+bad) || strings.Contains(r.stderr, ".tmp") {
			t.Errorf("the message does not name the path as it was given: %s", r.stderr)
		}
	}
	// A device is written to, never replaced.
	vscan(t, "scan", "--content", c.dir, "--target", target, "--output", "/dev/null").want(t, 1, "", "")
	if fi, err := os.Stat("/dev/null"); err != nil || fi.Mode().IsRegular() {
		t.Fatalf("/dev/null was replaced: %v %v", fi, err)
	}
}

// The error for a mistyped target lists the forms the command accepts.
func TestTargetFormsInErrors(t *testing.T) {
	for _, target := range []string{"http:/x", "htp://x", "localhost"} {
		r := vscan(t, "scan", "--content", "x", "--target", target).want(t, 2, "", "http://host[:port] or https://host[:port]")
		if !strings.Contains(r.stderr, "docker:<container>") {
			t.Errorf("%s: %s", target, r.stderr)
		}
		// "vscan facts" does not take http targets and does not offer them.
		r = vscan(t, "facts", "--target", target).want(t, 2, "", "docker:<container>")
		if strings.Contains(r.stderr, "https://host") {
			t.Errorf("facts, %s: %s", target, r.stderr)
		}
	}
	r := vscan(t, "scan", "--content", "x", "--target", "htp://scan:hunter2@host").want(t, 2, "", "<redacted>")
	if strings.Contains(r.stderr, "hunter2") {
		t.Errorf("the message repeats a password: %s", r.stderr)
	}
}

func TestScanHTTPTargets(t *testing.T) {
	now := time.Now()
	c := newContent(t, 1, now, now.Add(time.Hour), "CVE-2021-23017", "CVE-2021-3156")
	nginx := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Header().Set("Server", "nginx/1.18.0") })
	plain := httptest.NewServer(nginx)
	defer plain.Close()
	tls := httptest.NewTLSServer(nginx)
	defer tls.Close()

	r := vscan(t, "scan", "--content", c.dir, "--target", plain.URL).want(t, 1, `"verdict": "potential"`, "")
	if err := schema.Validate(schema.ReportID, []byte(r.stdout)); err != nil {
		t.Errorf("the report does not validate: %v", err)
	}
	vscan(t, "scan", "--content", c.dir, "--target", tls.URL).want(t, 2, "certificate", "was not scanned")
	r = vscan(t, "scan", "--content", c.dir, "--target", tls.URL, "--probe-insecure-tls").want(t, 1, `"verdict": "potential"`, "warning: TLS certificates")
	if n := strings.Count(r.stderr, "TLS certificates"); n != 1 {
		t.Errorf("%d TLS warnings, want 1", n)
	}
}

func TestFacts(t *testing.T) {
	det := repoFile(t, "content", "detections", "CVE-2024-6387.json")
	nginx := repoFile(t, "content", "detections", "CVE-2021-23017.json")
	target := "rootfs:" + rootfs(t, sshVulnerable)
	parse := func(r result) *model.Facts {
		t.Helper()
		if err := schema.Validate(schema.FactsID, []byte(r.stdout)); err != nil {
			t.Fatalf("the output is not a facts document: %v\n%s", err, r.stdout)
		}
		var f model.Facts
		if err := json.Unmarshal([]byte(r.stdout), &f); err != nil {
			t.Fatal(err)
		}
		return &f
	}
	f := parse(vscan(t, "facts", "--target", target).want(t, 0, "", ""))
	if g := strings.Join(f.Groups(), " "); g != "os pkg" || f.Pkg["openssh-server"].Version != sshVulnerable {
		t.Errorf("without --for: groups %q, packages %v", g, f.Pkg)
	}
	for _, args := range [][]string{{"--for", det, nginx}, {"--for", det, "--for", nginx}} {
		f = parse(vscan(t, append([]string{"facts", "--target", target}, args...)...).want(t, 0, "", ""))
		if f.SSHD["permitrootlogin"] != "no" || f.Unit["ssh.service"].Enabled == nil || f.Product == nil {
			t.Errorf("%v: sshd %v, unit %v, product %v", args, f.SSHD, f.Unit, f.Product)
		}
	}
	// The output of facts is the input of eval.
	file := write(t, filepath.Join(t.TempDir(), "facts.json"), marshal(t, f))
	vscan(t, "eval", "--detection", det, "--facts", file).want(t, 1, `"verdict": "exposed"`, "")

	vscan(t, "facts", "--target", "rootfs:"+filepath.Join(t.TempDir(), "gone")).want(t, 2, "", "no such file")
	vscan(t, "facts", "--target", target, "--for", filepath.Join(t.TempDir(), "gone.json")).want(t, 2, "", "no such file")
}

// The exit code of the process is the code of the command.
func TestProcessExitCode(t *testing.T) {
	c := freshContent(t)
	for want, args := range map[int][]string{
		0: {"version"},
		1: {"scan", "--content", c.dir, "--target", "rootfs:" + rootfs(t, sshVulnerable)},
		2: {"nonsense"},
		3: {"content", "pull", "--source", c.dir, "--trust", t.TempDir(), "--state", t.TempDir()},
	} {
		cmd := exec.Command(os.Args[0], args...)
		cmd.Env = append(os.Environ(), "VSCAN_TEST_AS_BINARY=1")
		out, _ := cmd.CombinedOutput()
		if got := cmd.ProcessState.ExitCode(); got != want {
			t.Errorf("%v: exit code %d, want %d\n%s", args, got, want, out)
		}
	}
}
