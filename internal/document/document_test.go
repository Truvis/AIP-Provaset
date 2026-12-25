package document

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/model"
	"provaset/schema"
)

// The files in testdata were written by scripts/windows/Record-Provaset.ps1 from
// the invented machines below scripts/windows/tests. None is from a real Windows.
func load(t *testing.T, name string) *Document {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	d, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func unknown(f *model.Facts) string {
	paths := f.UnknownPaths()
	return strings.Join(paths, " ")
}

func TestFactsOfRecordedMachines(t *testing.T) {
	type want struct{ os, build, restart, unknown string }
	for name, w := range map[string]want{
		"server-2022-administrator": {"windows-server 2022 Server x64", "10.0.20348.6016", "false", "winsvc.http.running"},
		"server-2022-standard": {"windows-server 2022 Server x64", "10.0.20348.6016", "false",
			"secureboot.ca2011_revoked winrole.ad-ds winsvc.http.running winsvc.lanmanserver.running winsvc.spooler.running winsvc.sshd.running winsvc.termservice.running winsvc.winrm.running winupdate.kb"},
		"server-2022-restart-due": {"windows-server 2022 Server x64", "10.0.20348.5870", "true", "winsvc.http.running"},
		"server-2025-hotpatch":    {"windows-server 2025 Server Core x64", "10.0.26100.32313", "false", "secureboot.ca2011_revoked winsvc.http.running"},
		"windows-11-24h2-arm64":   {"windows-client 11-24h2 Client arm64", "10.0.26100.10248", "false", "secureboot.ca2011_revoked winsvc.http.running"},
		"server-2019":             {"windows-server 2019 Server x64", "10.0.17763.6293", "false", "winsvc.http.running"},
	} {
		f := load(t, name).Facts(name)
		got := want{os: f.OS.ID + " " + f.OS.VersionID + " " + f.OS.Installation + " " + f.OS.Arch, build: f.OS.Build, unknown: unknown(f)}
		if f.WinUpdate.RestartDue != nil {
			got.restart = fmt.Sprint(*f.WinUpdate.RestartDue)
		}
		if got != w {
			t.Errorf("%s:\n got %+v\nwant %+v", name, got, w)
		}
		raw, err := json.Marshal(f)
		if err != nil {
			t.Fatal(err)
		}
		if err := schema.Validate(schema.FactsID, raw); err != nil {
			t.Errorf("%s: the facts do not pass the schema: %v", name, err)
		}
	}
	f := load(t, "server-2022-administrator").Facts("x")
	if got := fmt.Sprint(f.WinUpdate.KB); got != "[{KB5075942 2026-12-09} {KB5074204 2026-12-09} {KB5012170 }]" {
		t.Error(got)
	}
	if f.WinReg["wintrust_padding_check"] != (model.WinRegFact{Exists: true, Value: "1"}) || f.WinReg["wintrust_padding_check_32"].Exists || f.WinReg["ipv6_disabled_components"].Value != "4294967295" {
		t.Errorf("%+v", f.WinReg)
	}
	if s := f.WinSvc["spooler"]; s.Start != "auto" || s.Running == nil || !*s.Running || f.WinSvc["dns"].Exists {
		t.Errorf("%+v", f.WinSvc)
	}
	if f.WinRole["ad-ds"].Installed { // only counters are registered there
		t.Error("a member server counts as a domain controller")
	}
}

// Every text of this machine was the planted word.
func TestAPlantedWordIsNowhere(t *testing.T) {
	raw, err := os.ReadFile("testdata/planted.json")
	if err != nil {
		t.Fatal(err)
	}
	facts, _ := json.Marshal(load(t, "planted").Facts("planted"))
	if strings.Contains(string(raw), "MARKER") || strings.Contains(string(facts), "MARKER") {
		t.Error("the planted word is in the file or in the facts")
	}
	if f := load(t, "planted").Facts("planted"); f.OS.VersionID != "" || f.OS.Build != "" {
		t.Errorf("a machine without a usable answer has a release: %+v", f.OS)
	}
}

// altered returns the document with one answer changed.
func altered(d *Document, id string, a Answer) *Document {
	c := *d
	c.Answers = maps.Clone(d.Answers)
	if a.State == "" {
		delete(c.Answers, id)
	} else {
		c.Answers[id] = a
	}
	return &c
}

// Whatever is refused, fails or is missing: a fact never looks better for it.
func TestEveryAnswerCanBeMissingRefusedOrFail(t *testing.T) {
	d := load(t, "server-2022-administrator")
	for _, id := range Questions() {
		for _, state := range []string{StateRefused, StateFailed, ""} {
			c := altered(d, id, Answer{State: state, Why: "AccessDenied"})
			if state == "" {
				c = altered(d, id, Answer{})
			}
			f := c.Facts("x")
			raw, _ := json.Marshal(f)
			if err := schema.Validate(schema.FactsID, raw); err != nil {
				t.Errorf("%s %s: %v", id, state, err)
			}
			switch {
			case strings.HasPrefix(id, "reg."), strings.HasPrefix(id, "role."), strings.HasPrefix(id, "svc."), strings.HasPrefix(id, "secureboot."), id == "net.listeners", id == "update.kb", id == "update.last_boot",
				id == "update.reboot_pending", id == "update.reboot_required", strings.HasPrefix(id, "os."):
				// Whether a service runs that does not exist is known, and the
				// one of HTTP is unknown already.
				if unknown(f) == unknown(d.Facts("x")) && id != "svc.http.running" && id != "svc.dns.running" {
					t.Errorf("%s %q is not listed as unknown", id, state)
				}
			}
			if strings.HasPrefix(id, "update.reboot") && f.WinUpdate.RestartDue != nil {
				t.Errorf("%s %q: the restart is %v", id, state, *f.WinUpdate.RestartDue)
			}
			if (id == "os.ubr" || id == "os.build" || id == "os.major") && f.OS.Build != "" {
				t.Errorf("%s %q: the build is %s", id, state, f.OS.Build)
			}
		}
	}
	// One sign is enough for "due", also when the other one was refused.
	c := altered(altered(d, "update.reboot_pending", Answer{State: StateOK, Value: []byte("true")}), "update.reboot_required", Answer{State: StateRefused})
	if due := c.Facts("x").WinUpdate.RestartDue; due == nil || !*due {
		t.Error("a restart that one sign shows is not seen")
	}
}

func TestParseRefuses(t *testing.T) {
	raw, err := os.ReadFile("testdata/server-2022-administrator.json")
	if err != nil {
		t.Fatal(err)
	}
	good := string(raw)
	if _, err := Parse([]byte("\xef\xbb\xbf" + good)); err != nil {
		t.Errorf("the mark of an editor on Windows: %v", err)
	}
	for name, change := range map[string][2]string{
		"another kind":            {`"provaset-facts"`, `"facts"`},
		"another format":          {`"schema_version": "1.0"`, `"schema_version": "2.0"`},
		"another family":          {`"family": "windows"`, `"family": "linux"`},
		"an unknown question":     {`"os.ubr"`, `"os.serial"`},
		"an unknown state":        {`"os.ubr": {"state":"ok"`, `"os.ubr": {"state":"fine"`},
		"a value that is refused": {`"os.ubr": {"state":"ok"`, `"os.ubr": {"state":"refused"`},
		"a text for a number":     {`"value":6016`, `"value":"6016"`},
		"a number below zero":     {`"value":6016`, `"value":-1`},
		"a fraction":              {`"value":6016`, `"value":6016.5`},
		"null":                    {`"value":6016`, `"value":null`},
		"a build that is text":    {`"value":"20348"`, `"value":"20348; whoami"`},
		"an edition with markup":  {`"ServerStandardEval"`, `"<script>"`},
		"a line break":            {`"ServerStandardEval"`, `"Server\n"`},
		"an unknown member":       {`"account"`, `"password": "x", "account"`},
		"a member twice":          {`"account"`, `"account": "standard", "account"`},
		"an unknown account":      {`"account": "administrator"`, `"account": "root"`},
		"a name with a zone":      {`"address":"127.0.0.1"`, `"address":"fe80::1%eth0"`},
		"no address":              {`"address":"127.0.0.1"`, `"address":"localhost"`},
		"a port out of range":     {`"port":5985`, `"port":70000`},
		"an update with a path":   {`"KB5075942"`, `"KB../../x"`},
		"a reason with a text":    {`"why":"NotListed"`, `"why":"no such user erika"`},
		"no time":                 {`"collected_at"`, `"collected"`},
		"cut off":                 {good[len(good)/2:], ``},
		"more behind it":          {"}\n", "}\n{}\n"},
	} {
		text := strings.Replace(good, change[0], change[1], 1)
		if name == "more behind it" {
			text = good + "{}"
		}
		if text == good {
			t.Fatalf("%s: nothing was changed", name)
		}
		if _, err := Parse([]byte(text)); err == nil {
			t.Errorf("%s: accepted", name)
		} else if len(err.Error()) > 400 {
			t.Errorf("%s: the message has %d characters", name, len(err.Error()))
		}
	}
	if _, err := Parse(make([]byte, MaxBytes+1)); err == nil {
		t.Error("a file that is too large is read")
	}
}

func TestStale(t *testing.T) {
	d := load(t, "server-2022-administrator")
	for _, c := range []struct {
		after time.Duration
		want  bool
	}{{0, false}, {MaxAge, false}, {MaxAge + time.Hour, true}, {-time.Hour, false}, {-48 * time.Hour, true}} {
		if got := d.Stale(d.CollectedAt.Add(c.after), MaxAge); (got != "") != c.want {
			t.Errorf("%s after the recording: %q", c.after, got)
		}
	}
}

func TestOpenStaysInItsDirectory(t *testing.T) {
	dir, outside := t.TempDir(), t.TempDir()
	raw, _ := os.ReadFile("testdata/server-2019.json")
	for _, p := range []string{filepath.Join(dir, "host1.json"), filepath.Join(outside, "secret.json")} {
		if err := os.WriteFile(p, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(outside, "secret.json"), filepath.Join(dir, "link.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "folder.json"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"facts:host1", "facts:host1.json"} {
		if _, err := Open(dir, target); err != nil {
			t.Errorf("%s: %v", target, err)
		}
	}
	for _, target := range []string{"facts:link", "facts:folder", "facts:none", "facts:", "facts:..", "facts:../secret", "facts:/etc/passwd", "facts:a/b", `facts:a\b`, "facts:a b", "facts:-x", "facts:a\n", "host1"} {
		if _, err := Open(dir, target); err == nil {
			t.Errorf("%q is opened", target)
		}
	}
	if _, err := Open("", "facts:host1"); err == nil {
		t.Error("a target without a directory is opened")
	}
}

// The scripts and this package ask the same questions, and both scripts hold the
// same reader.
func TestScriptsAskTheSameQuestions(t *testing.T) {
	region := regexp.MustCompile(`(?s)# region PROVASET READER.*# endregion PROVASET READER\n`)
	var parts []string
	for _, name := range []string{"Read-ProvasetFacts.ps1", "Record-Provaset.ps1"} {
		raw, err := os.ReadFile(filepath.Join("../../scripts/windows", name))
		if err != nil {
			t.Fatal(err)
		}
		for i, c := range raw {
			if c > 126 || c < 32 && c != '\n' {
				t.Fatalf("%s: byte %d is not plain ASCII. Windows PowerShell 5.1 would read it wrongly", name, i)
			}
		}
		parts = append(parts, region.FindString(string(raw)))
	}
	if parts[0] == "" || parts[0] != parts[1] {
		t.Error("the reader part of the two scripts differs. Run scripts/windows/tests/same_reader.py")
	}
	for _, name := range []string{"server-2022-administrator", "planted"} {
		if got := slices.Sorted(maps.Keys(load(t, name).Answers)); !slices.Equal(got, Questions()) {
			t.Errorf("%s: the scripts answer %v, and the table has %v", name, got, Questions())
		}
	}
	for _, n := range model.WinRegNames() {
		if !strings.Contains(parts[0], "'reg."+n+"'") {
			t.Errorf("the scripts do not read %s", n)
		}
	}
}
