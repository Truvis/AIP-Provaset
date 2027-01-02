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
			"secureboot.ca2011_revoked winrole.ad-ds winsvc.http.running winsvc.lanmanserver.running winsvc.spooler.running winsvc.sshd.running winsvc.termservice.running winsvc.winrm.running winupdate.kb winupdate.started_build"},
		"server-2022-restart-due": {"windows-server 2022 Server x64", "10.0.20348.5870", "true", "winsvc.http.running"},
		"server-2025-hotpatch":    {"windows-server 2025 Server Core x64", "10.0.26100.32313", "false", "secureboot.ca2011_revoked winsvc.http.running"},
		"windows-11-24h2-arm64":   {"windows-client 11-24h2 Client arm64", "10.0.26100.10248", "false", "secureboot.ca2011_revoked winsvc.http.running winupdate.kernel_file"},
		"windows-11-26h2-standard": {"windows-client 11-26h2 Client x64", "10.0.26300.7003", "false",
			"parts.windows-program.citrix-workspace-app parts.windows-program.firefox parts.windows-program.firefox-esr parts.windows-program.google-chrome parts.windows-program.trueconf-client parts.windows-program.wps-office secureboot.ca2011_revoked winsvc.http.running"},
		"server-2012-r2": {"windows-server 2012-r2 Server x64", "6.3.9600.20144", "false", "parts.windows-program.dotnet-framework winsvc.http.running winupdate.lcu_version winupdate.newest_rollup"},
		"server-2019":    {"windows-server 2019 Server x64", "10.0.17763.6293", "false", "winsvc.http.running winupdate.lcu_version"},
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

// The four builds beside the one of the registry, as the machine writes them.
func TestTheWitnessesOfTheBuild(t *testing.T) {
	builds := func(d *Document) string {
		u := d.Facts("x").WinUpdate
		return strings.Join([]string{u.StartedBuild, u.KernelFile, u.LCUVersion, u.NewestRollup}, " ")
	}
	for name, want := range map[string]string{
		"windows-11-26h2-standard": "10.0.26100.7000 10.0.26100.7000 10.0.26100.7003 10.0.26100.7003",
		"server-2022-restart-due":  "10.0.20348.5870 10.0.20348.6016 10.0.20348.5870 10.0.20348.6016",
		"server-2022-standard":     " 10.0.20348.6016 10.0.20348.6016 10.0.20348.6016",
		"planted":                  "   ",
	} {
		if got := builds(load(t, name)); got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
	d := load(t, "windows-11-26h2-standard")
	for _, c := range []struct{ id, value, want, unknown string }{
		{"update.rollups", `[]`, "10.0.26100.7000 10.0.26100.7000 10.0.26100.7003 ", "winupdate.newest_rollup"},
		// From the time before the upgrade, and of another release with a higher number.
		{"update.rollups", `[{"version":"22621.9999.1.1"},{"version":"26100.6990.1.4"},{"version":"26200.8000.1.1"}]`, "10.0.26100.7000 10.0.26100.7000 10.0.26100.7003 10.0.26100.6990", ""},
		{"update.rollups", `[{"version":"22621.9999.1.1"}]`, "10.0.26100.7000 10.0.26100.7000 10.0.26100.7003 ", "winupdate.newest_rollup"},
		{"update.started_build", `"10.0.26100.07000"`, " 10.0.26100.7000 10.0.26100.7003 10.0.26100.7003", "winupdate.started_build"},
	} {
		x := altered(d, c.id, Answer{State: StateOK, Value: []byte(c.value)})
		if got := builds(x); got != c.want || strings.Contains(unknown(x.Facts("x")), "winupdate.") != (c.unknown != "") || !strings.Contains(unknown(x.Facts("x")), c.unknown) {
			t.Errorf("%s %s: %q, unknown %s", c.id, c.value, got, unknown(x.Facts("x")))
		}
	}
}

// A file from a private PC: what was read and not kept is unknown, with that reason, and never "no open ports".
func TestWhatAPrivatePCKeepsIsUnknown(t *testing.T) {
	d := load(t, "windows-11-24h2-arm64")
	for _, id := range []string{"net.listeners", "update.last_boot"} {
		d.Answers[id] = Answer{State: StateFailed, Why: "NotKept"}
	}
	f := d.Facts("own-pc")
	found := 0
	for _, u := range f.Unknown {
		if (u.Path == model.UnknownListeners || u.Path == "winupdate.last_boot") && strings.Contains(u.Reason, "private PC") {
			found++
		}
	}
	if found != 2 || f.Listeners != nil || f.OS.Build != "10.0.26100.10248" {
		t.Errorf("unknown %v, listeners %v, build %s", f.Unknown, f.Listeners, f.OS.Build)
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
				id == "update.started_build", id == "update.kernel_file", id == "update.lcu_version", id == "update.rollups",
				id == "update.reboot_pending", id == "update.reboot_required", strings.HasPrefix(id, "os.") && id != "os.version_text", // only a Windows without os.major needs it
				strings.HasPrefix(id, "programs.") && id != "programs.sharepoint_wizard_due" && id != "programs.office_c2r_kinds" && id != "programs.internet_explorer" && id != "programs.net_framework_35":
				// Whether a service runs that does not exist is known, and the
				// one of HTTP is unknown already.
				if unknown(f) == unknown(d.Facts("x")) && id != "svc.http.running" && id != "svc.dns.running" {
					t.Errorf("%s %q is not listed as unknown", id, state)
				}
			}
			if (id == "update.reboot_pending" || id == "update.reboot_required") && f.WinUpdate.RestartDue != nil {
				t.Errorf("%s %q: the restart is %v", id, state, *f.WinUpdate.RestartDue)
			}
			if (id == "os.ubr" || id == "os.build" || id == "os.major") && f.OS.Build != "" {
				t.Errorf("%s %q: the build is %s", id, state, f.OS.Build)
			}
		}
	}
	// One sign is enough for "due", also when the others were refused.
	yes, refused := Answer{State: StateOK, Value: []byte("true")}, Answer{State: StateRefused}
	signs := []string{"update.reboot_pending", "update.reboot_required", "update.agent_restart"}
	for _, sign := range signs {
		c := d
		for _, id := range signs {
			c = altered(c, id, refused)
		}
		if due := altered(c, sign, yes).Facts("x").WinUpdate.RestartDue; due == nil || !*due {
			t.Errorf("a restart that only %s shows is not seen", sign)
		}
	}
	// The update agent may refuse an ordinary account. Both keys are enough for "no".
	if due := altered(d, "update.agent_restart", refused).Facts("x").WinUpdate.RestartDue; due == nil || *due {
		t.Error("without the update agent nobody knows that no restart is due")
	}
}

// A file of the first version of the recorder, which asked fewer questions, is
// still read.
func TestAnOlderFileIsRead(t *testing.T) {
	d := load(t, "server-2022-administrator")
	for id := range d.Answers {
		if strings.HasPrefix(id, "run.") || slices.Contains([]string{"update.agent_restart", "update.packages_pending", "update.reboot_in_progress", "update.lcu_version", "update.rollups", "update.started_build", "update.started_at"}, id) {
			d = altered(d, id, Answer{})
		}
	}
	d.Recorder.Version = "1.0"
	raw, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	old, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if f := old.Facts("x"); unknown(f) != unknown(d.Facts("x")) || f.WinUpdate.RestartDue == nil {
		t.Errorf("%s", unknown(f))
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
		"an edition with a name":  {`"ServerStandardEval"`, `"ServerErikaMustermann"`},
		"a day with a text":       {`"text":"12/9/2026"`, `"text":"Erika"`},
		"a package with a name":   {`"version":"20348.6016.1.8"`, `"version":"Package_for_Erika"`},
		"a state that is text":    {`"state":112`, `"state":"installed"`},
		"a package from 1601":     {`"at":"2026-12-09T02:00:00Z"`, `"at":"1601-01-01T00:00:01Z"`},
		"another kind of login":   {`"interactive"`, `"erika"`},
		"another language":        {`"run.language": {"state":"ok","value":"en-US"`, `"run.language": {"state":"ok","value":"Erika"`},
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
	// The names of editions are a closed list of words, in one line on both sides.
	if !strings.Contains(parts[0], "$PvsEdition = '^"+editions+"$'") {
		t.Error("the words of the editions differ between the scripts and table.go")
	}
	for _, name := range []string{"server-2022-administrator", "planted"} {
		if got := slices.Sorted(maps.Keys(load(t, name).Answers)); !slices.Equal(got, Questions()) {
			t.Errorf("%s: the scripts answer %v, and the table has %v", name, got, Questions())
		}
	}
	// The closed table of programs, on both sides.
	table := regexp.MustCompile(`(?s)\$PvsPrograms = \[ordered\]@\{(.*?)\n\}`).FindStringSubmatch(parts[0])[1]
	var ids []string
	for _, m := range regexp.MustCompile(`(?m)^    '([a-z0-9-]+)' +=`).FindAllStringSubmatch(table, -1) {
		ids = append(ids, m[1])
	}
	if slices.Sort(ids); !slices.Equal(ids, slices.Sorted(maps.Keys(programs))) {
		t.Errorf("the scripts look for %v, and programs.go has %v", ids, slices.Sorted(maps.Keys(programs)))
	}
	for _, n := range model.WinRegNames() {
		if !strings.Contains(parts[0], "'reg."+n+"'") {
			t.Errorf("the scripts do not read %s", n)
		}
	}
}
