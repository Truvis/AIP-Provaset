package main

import (
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestExampleConfigs(t *testing.T) {
	for _, name := range []string{"vscan.yaml", "ssh/vscan.yaml", "host-rootfs/vscan.yaml"} {
		data, err := os.ReadFile(repoFile(t, "examples", name))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := parseConfig(data); err != nil {
			t.Errorf("examples/%s: %v", name, err)
		}
	}

	data, err := os.ReadFile(repoFile(t, "examples", "vscan.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := parseConfig(data)
	if err != nil {
		t.Fatal(err)
	}
	var want config
	want.Version = 1
	want.Content.Source = "https://raw.githubusercontent.com/OWNER/REPO/main/content"
	want.Content.TrustDir = "/trust"
	want.Content.StateDir = "/data/state"
	want.Content.PullInterval = duration(time.Hour)
	want.Content.PullJitter = duration(10 * time.Minute)
	want.Content.MaxContentAge = duration(720 * time.Hour)
	want.Scan.Interval = duration(6 * time.Hour)
	want.Scan.Jitter = duration(5 * time.Minute)
	want.Scan.OnStart = true
	want.SSH.KeyFile = "/secrets/ssh/id_ed25519"
	want.SSH.KnownHostsFile = "/secrets/ssh/known_hosts"
	want.Report.Dir = "/data/reports"
	want.Report.Format = "json"
	want.Targets = []string{"local:", "rootfs:/host", "ssh://vscan@host1.example.internal:22", "https://www.example.internal"}
	if !reflect.DeepEqual(got, &want) {
		t.Errorf("examples/vscan.yaml reads as\n%+v\nwant\n%+v", got, &want)
	}
}

const minimalConfig = `version: 1
content:
  source: /content
  trust_dir: /trust
  state_dir: /state
  pull_interval: 1h
scan:
  interval: 6h
report:
  dir: /reports
targets:
  - "local:"
`

func TestConfigDefaults(t *testing.T) {
	c, err := parseConfig([]byte(minimalConfig))
	if err != nil {
		t.Fatal(err)
	}
	if !c.Scan.OnStart || c.Scan.Strict || c.Report.Format != "json" || c.Content.PullJitter != 0 || c.Content.MaxContentAge != 0 || c.Scan.Jitter != 0 {
		t.Errorf("defaults: %+v", c)
	}
	c, err = parseConfig([]byte(strings.Replace(minimalConfig, "interval: 6h", "interval: 6h\n  on_start: false\n  jitter: 0", 1)))
	if err != nil || c.Scan.OnStart {
		t.Errorf("on_start: false gives %+v, %v", c, err)
	}
}

func TestConfigErrors(t *testing.T) {
	swap := func(old, new string) string {
		if !strings.Contains(minimalConfig, old) {
			t.Fatalf("%q is not in the minimal configuration", old)
		}
		return strings.Replace(minimalConfig, old, new, 1)
	}
	cases := []struct{ name, text, want string }{
		{"empty", "", "empty"},
		{"not yaml", "version: [", "yaml"},
		{"a list", "- a\n- b\n", "cannot unmarshal"},
		{"unknown top-level key", minimalConfig + "extra: 1\n", "field extra not found"},
		{"unknown key in a section", swap("interval: 6h", "interval: 6h\n  on_startup: true"), "field on_startup not found"},
		{"misspelt section", swap("report:", "reports:"), "field reports not found"},
		{"a secret has no key", swap("trust_dir:", "token: abc\n  trust_dir:"), "field token not found"},
		{"no way to switch the host key check off", minimalConfig + "ssh:\n  insecure_host_key: true\n", "field insecure_host_key not found"},
		{"repeated key", swap("interval: 6h", "interval: 6h\n  interval: 7h"), "already defined"},
		{"second document", minimalConfig + "---\nversion: 1\n", "more than one"},
		{"no version", swap("version: 1", ""), "version must be 1"},
		{"other version", swap("version: 1", "version: 2"), "version must be 1"},
		{"duration without a unit", swap("interval: 6h", "interval: 6"), `"6" is not a duration`},
		{"duration in days", swap("interval: 6h", "interval: 6d"), `"6d" is not a duration`},
		{"negative duration", swap("interval: 6h", "interval: -6h"), "is not a duration"},
		{"duration is a list", swap("interval: 6h", "interval: [6h]"), "is not a duration"},
		{"zero scan interval", swap("interval: 6h", "interval: 0"), "scan.interval is required"},
		{"no pull interval", swap("  pull_interval: 1h\n", ""), "content.pull_interval is required"},
		{"no source", swap("  source: /content\n", ""), "content.source is required"},
		{"plain http source", swap("source: /content", "source: http://example.com/content"), "plain http"},
		{"no trust", swap("  trust_dir: /trust\n", ""), "content.trust_dir is required"},
		{"no state", swap("  state_dir: /state\n", ""), "content.state_dir is required"},
		{"no report dir", swap("dir: /reports", "format: json"), "report.dir is required"},
		{"unknown format", swap("dir: /reports", "dir: /reports\n  format: xml"), "report.format"},
		{"no targets", swap("  - \"local:\"\n", ""), "at least one entry"},
		{"unquoted local:", swap("\"local:\"", "local:"), "cannot unmarshal"},
		{"unknown target", swap("local:", "gopher://x"), "targets[0]: invalid target"},
		{"repeated target", minimalConfig + "  - \"local:\"\n", "listed twice"},
		{"ssh without known_hosts", swap("local:", "ssh://scan@host1"), "ssh.known_hosts_file"},
		{"strict is not a boolean", swap("interval: 6h", "interval: 6h\n  strict: maybe"), "cannot unmarshal"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := parseConfig([]byte(c.text))
			if err == nil {
				t.Fatalf("accepted as %+v", got)
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Errorf("error %q, want %q", err, c.want)
			}
		})
	}

	// Every problem is named at once, and no credential is repeated.
	_, err := parseConfig([]byte("version: 3\ncontent:\n  source: https://u:hunter2@example.com/c\ntargets:\n  - ssh://u:hunter2@host1\n"))
	if err == nil {
		t.Fatal("accepted")
	}
	for _, want := range []string{"version must be 1", "credentials", "trust_dir", "state_dir", "pull_interval", "scan.interval", "report.dir", "targets[0]"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("%q is not named in %q", want, err)
		}
	}
	if strings.Contains(err.Error(), "hunter2") {
		t.Errorf("a password is repeated: %v", err)
	}
}
