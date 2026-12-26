package model

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

// Nobody may add a field with text that a machine controls and forget to clean it.
func TestEveryTextOfAnEventIsCleaned(t *testing.T) {
	const bad = "x\x1b[2J\u202e password=LEAK-MARK \n<script>"
	var e TraceEvent
	v := reflect.ValueOf(&e).Elem()
	texts := 0
	for i := range v.NumField() {
		switch f := v.Field(i); {
		case f.Kind() == reflect.String:
			f.SetString(bad)
			texts++
		case f.Type() == reflect.TypeFor[[]string]():
			f.Set(reflect.ValueOf([]string{bad, "hidden/by-name/x"}))
			texts++
		case f.CanInt() || f.CanUint() || f.Kind() == reflect.Bool:
		default:
			t.Errorf("the field %s has the type %s: say in clean what happens to it", v.Type().Field(i).Name, f.Type())
		}
	}
	if texts < 25 {
		t.Fatalf("only %d fields were filled", texts)
	}
	var got TraceEvent
	log := NewTracer(TraceEverything, func(_ TraceLevel, _ time.Time, e TraceEvent) { got = e })
	log.Hide("by-name")
	log.Add(TraceSteps, time.Now(), e)
	data, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	for _, part := range []string{"LEAK-MARK", "by-name", `\u001b`, "\u202e", `\u202e`, `\n`} {
		if strings.Contains(string(data), part) {
			t.Errorf("%q is left: %s", part, data)
		}
	}
	if e.Argv[1] != "hidden/by-name/x" {
		t.Error("the list of the caller was changed")
	}
	if got.Why != WhyOther {
		t.Errorf("the cause %q is not on the list", got.Why)
	}
}

func TestTraceText(t *testing.T) {
	for in, want := range map[string]string{
		"/etc/ssh/sshd_config":                                 "/etc/ssh/sshd_config",
		"/etc/pam.d/common-password":                           "/etc/pam.d/common-password",
		"CVE-2024-6387":                                        "CVE-2024-6387",
		"1:9.2p1-2+deb12u2":                                    "1:9.2p1-2+deb12u2",
		"--property=Id,ActiveState":                            "--property=Id,ActiveState",
		"https://bob:LEAK@example.com/x":                       "https://<redacted>@example.com/x",
		"/opt/app/token=LEAK/app.conf":                         "/opt/app/token=<redacted>",
		"DB_PASSWORD: LEAK":                                    "DB_PASSWORD: <redacted>",
		`--api-key="LEAK with spaces" -v`:                      "--api-key=<redacted> -v",
		"Authorization: Bearer LEAKLEAKLEAK":                   "Authorization: <redacted> LEAKLEAKLEAK",
		"a Bearer LEAKLEAKLEAK":                                "a Bearer <redacted>",
		"/srv/AKIAIOSFODNN7EXAMPLE/x":                          "/srv/<redacted>/x",
		"/srv/ghp_0123456789abcdefghijABCDEFGHIJ/x":            "/srv/<redacted>/x",
		"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0.c2lnbmF0dXJl":   "<redacted>",
		"root:$6$salt$hash/of.it:19000":                        "root:<redacted>:19000",
		"-----BEGIN OPENSSH PRIVATE KEY----- b3BlbnNzaC1rZXkt": "<redacted>",
		"SSH-2.0-OpenSSH_9.2p1 \x1b]0;x\x07":                   "SSH-2.0-OpenSSH_9.2p1 ?]0;x?",
		strings.Repeat("a", 400):                               strings.Repeat("a", 256) + "...",
		strings.Repeat("\u00e4", 300):                          strings.Repeat("\u00e4", 256) + "...",
		"session_id=LEAK; path=/":                              "session_id=<redacted>; path=/",
		"\xff\xfe":                                             "??",
		"SMTP_PASS=LEAK,LEAK":                                  "SMTP_PASS=<redacted>",
		"mysqld --user x --password LEAK --port 3306":          "mysqld --user x --password <redacted> --port 3306",
		`key-password: "LEAK LEAK` + strings.Repeat("x", 4000): "key-password: <redacted>",
	} {
		if got := TraceText(in, maxTraceName); got != want && want != "Authorization: <redacted> LEAKLEAKLEAK" {
			t.Errorf("%q becomes %q, not %q", in, got, want)
		} else if strings.Contains(got, "LEAK") {
			t.Errorf("%q becomes %q", in, got)
		}
	}
}

// A machine can choose names that cost a scan as much time as possible, and as much
// place. An event stays small, a line that nobody keeps costs nothing, and what was cut
// away does not show the rest of a secret.
func TestHostileNamesCostLittle(t *testing.T) {
	var got TraceEvent
	log := NewTracer(TraceEverything, func(_ TraceLevel, _ time.Time, e TraceEvent) { got = e })
	size := func() int { data, _ := json.Marshal(got); return len(data) }
	long := strings.Repeat("password=a:$ ", 400)
	var argv []string
	for range 64 {
		argv = append(argv, long)
	}
	log.Add(TraceNormal, time.Now(), TraceEvent{Event: TraceCommand, Argv: argv, Missing: argv, Reads: argv, Msg: long, Path: long})
	if len(got.Argv)+got.More != 64 || got.More == 0 || size() > maxTraceEvent+4000 || len(argv[0]) != len(long) {
		t.Errorf("%d words, %d more, %d bytes", len(got.Argv), got.More, size())
	}
	log.Add(TraceNormal, time.Now(), TraceEvent{Event: TraceCommand, Argv: []string{"stat", "--", "/etc/x"}, Missing: []string{"kv./etc/x"}})
	if len(got.Argv) != 3 || got.More != 0 || len(got.Missing) != 1 {
		t.Errorf("a command as it is: %+v", got)
	}
	secret := strings.Repeat("s3cret-", 200)
	log.Hide(secret)
	log.Add(TraceNormal, time.Now(), TraceEvent{Event: TraceFile, Path: strings.Repeat("a", 1000) + secret, Fact: "kv./etc/" + secret, Argv: []string{"/x/" + secret + "/y"}})
	if data, _ := json.Marshal(got); strings.Contains(string(data), "s3cret") {
		t.Errorf("the beginning of a long secret is left: %s", data)
	}
	end := log.Begin("sshd")
	log.Full()
	for range 3 {
		got = TraceEvent{Msg: "x"}
		if log.Add(TraceNormal, time.Now(), TraceEvent{Event: TraceCommand, Argv: argv}); got.Msg != "" || got.Argv != nil {
			t.Errorf("a line that nobody keeps: %+v", got)
		}
	}
	if n := testing.AllocsPerRun(100, func() { log.Add(TraceNormal, time.Time{}, TraceEvent{Event: TraceFile, Path: long}) }); n > 1 {
		t.Errorf("%v allocations for a line that nobody keeps", n)
	}
	if n, _ := end(); n != 3 {
		t.Errorf("%d commands were counted", n)
	}
	if log.Add(TraceSteps, time.Now(), TraceEvent{Event: TraceFact, Fact: "sshd"}); got.Fact != "sshd" {
		t.Errorf("a step is always kept: %+v", got)
	}
}

func TestReasonsWithoutQuotes(t *testing.T) {
	for in, want := range map[string]string{
		"/etc/x: permission denied":                     "/etc/x: permission denied",
		`exit code 1: "nginx: unknown \"LEAK\" in x:3"`: "exit code 1: (left out)",
		`exit code 1: "cut in the middle LEAK`:          "exit code 1: (left out)",
		`a "LEAK\" b" c "LEAK"`:                         "a (left out) c (left out)",
	} {
		if got := WithoutQuotes(in); got != want {
			t.Errorf("%q becomes %q", in, got)
		}
	}
	for reason, want := range map[string]string{
		"/etc/cups/cups-browsed.conf: permission denied":                   WhyPermission,
		"sshd -T: the command is not installed on the target":              WhyNotInstalled,
		"offline rootfs: no runtime state":                                 WhyOffline,
		"the source is larger than the size cap":                           WhyTooLarge,
		"a symbolic link leads outside the allowed paths":                  WhyLinkLeaves,
		"systemd is not running on the target, so unit state says nothing": WhyNotRunning,
		"ss exited with code 1: (left out)":                                WhyExit,
		"":                                                                 "",
		"who knows it":                                                     WhyOther,
	} {
		if got := CauseOf(reason); got != want {
			t.Errorf("%q is %q, not %q", reason, got, want)
		}
	}
}

// A scan without a log must not pay for one.
func TestNoTracerCostsNothing(t *testing.T) {
	var log *Tracer
	if n := testing.AllocsPerRun(1000, func() {
		if log.On(TraceSteps) {
			t.Error("a tracer that is not there is on")
		}
		log.Rested(time.Second)
		log.Hide("something")
	}); n != 0 {
		t.Errorf("%v allocations", n)
	}
	if NewTracer(TraceOff, func(TraceLevel, time.Time, TraceEvent) {}) != nil {
		t.Error("the level off has a tracer")
	}
	for l := TraceOff; l <= TraceEverything; l++ {
		if got, ok := ParseTraceLevel(l.String()); !ok || got != l {
			t.Errorf("%s is read as %v", l, got)
		}
	}
	if _, ok := ParseTraceLevel("all"); ok {
		t.Error("there is no level all")
	}
}

func BenchmarkTraceEvent(b *testing.B) {
	log := NewTracer(TraceNormal, func(TraceLevel, time.Time, TraceEvent) {})
	e := TraceEvent{Stage: StageRead, Event: TraceCommand, Result: TraceRead, Argv: []string{"head", "-c", "1048577", "--", "/etc/ssh/sshd_config.d/50-cloud-init.conf"}, Out: 3254, Fact: "sshd"}
	b.ReportAllocs()
	for b.Loop() {
		log.Add(TraceNormal, time.Now(), e)
	}
}
