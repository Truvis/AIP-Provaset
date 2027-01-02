package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"provaset/internal/model"
	"provaset/internal/policy"
	"provaset/internal/spectest"
)

func copyTest(t *testing.T, kind, name string, change ...string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(spectest.RepoRoot(t), "schema", "testdata", "valid", "realtest."+kind+".json"))
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(file, []byte(strings.NewReplacer(change...).Replace(string(raw))), 0o644); err != nil {
		t.Fatal(err)
	}
	return file
}

func TestLintTest(t *testing.T) {
	good := copyTest(t, "kernel", "kernel-bpf.json")
	harm := copyTest(t, "web", "web-writes.json", `"path": "/"`, `"path": "/cgi-bin/reboot"`)
	out, _, code := said(provaset(t, "lint-test", good))
	if code != model.ExitOK || !strings.Contains(out, "ok, class asks") {
		t.Errorf("%d %s", code, out)
	}
	out, _, code = said(provaset(t, "lint-test", good, harm))
	if code != model.ExitFindings || !strings.Contains(out, "stands for an action") || !strings.Contains(out, "1 of 2 tests pass") {
		t.Errorf("%d %s", code, out)
	}
	if _, _, code = said(provaset(t, "lint-test", filepath.Join(t.TempDir(), "nothing.json"))); code != model.ExitError {
		t.Errorf("a file that is not there: %d", code)
	}
}

// TestTryRefuses: the command goes by the rules of a scan, whoever types it.
func TestTryRefuses(t *testing.T) {
	kernel := copyTest(t, "kernel", "kernel-bpf.json")
	touch := copyTest(t, "web", "web-writes.json", `"method": "OPTIONS"`, `"method": "PROPFIND"`, `"class": "asks"`, `"class": "touches"`)
	harm := copyTest(t, "web", "web-writes.json", `"path": "/"`, `"path": "/cgi-bin/reboot"`)
	for name, c := range map[string]struct {
		args []string
		want string
	}{
		"a test that touches, without the word": {[]string{"--test", touch, "--target", "http://127.0.0.1:1"}, "--touch"},
		"a harmful test":                        {[]string{"--test", harm, "--target", "http://127.0.0.1:1"}, "nothing was asked"},
		"a device":                              {[]string{"--test", kernel, "--target", "snmp://scan@10.0.0.1"}, "have no real tests"},
		"a disk":                                {[]string{"--test", kernel, "--target", "rootfs:" + t.TempDir()}, "nothing runs there"},
		"a flood":                               {[]string{"--test", kernel, "--target", "local:", "--times", "100000"}, "1 to 1000"},
		"no target":                             {[]string{"--test", kernel}, "are required"},
	} {
		if _, errs, code := said(provaset(t, append([]string{"try"}, c.args...)...)); code != model.ExitError || !strings.Contains(errs, c.want) {
			t.Errorf("%s: %d %s", name, code, errs)
		}
	}
}

func TestExampleRules(t *testing.T) {
	r, err := policy.Read(filepath.Join(spectest.RepoRoot(t), "examples", "rules.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	now := r.Policies[1].Until.AddDate(0, 0, -1)
	if r.Decide(policy.TestsAsk, policy.Subject{Target: "ssh://scan@10.1.2.9"}, now).On || !r.Decide(policy.TestsTouch, policy.Subject{Target: "ssh://scan@10.1.2.3"}, now).On {
		t.Error("the example does not do what it says")
	}
}

func said(r result) (out, errs string, code int) { return r.stdout, r.stderr, r.code }
