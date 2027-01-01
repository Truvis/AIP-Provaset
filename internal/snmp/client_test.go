package snmp_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"provaset/internal/snmp"
	"provaset/internal/snmp/snmptest"
)

const (
	marker = "PVS-MARKER-7431-auth-secret-of-one"
	second = "PVS-MARKER-7431-privacy-secret-two"
)

var descr = snmp.MustOID("1.3.6.1.2.1.1.1.0")

func honest() *snmptest.Agent {
	return &snmptest.Agent{
		Engine: []byte{0x80, 0, 0x30, 0x44, 4, 'f', 'w', '1'}, User: "provaset", AuthSecret: marker, PrivacySecret: second,
		Objects: map[string]any{
			"1.3.6.1.2.1.1.1.0": "Example Router", "1.3.6.1.2.1.1.2.0": snmptest.OID("1.3.6.1.4.1.99999.1"), "1.3.6.1.2.1.1.7.0": -129,
			"1.3.6.1.2.1.47.1.1.1.1.5.1": 3, "1.3.6.1.2.1.47.1.1.1.1.5.2": 10, "1.3.6.1.2.1.47.1.1.1.1.5.300": 9, "1.3.6.1.2.1.47.1.1.1.1.13.1": "R-1",
		},
	}
}

func user() snmp.User {
	return snmp.User{Name: "provaset", AuthSecret: []byte(marker), PrivacySecret: []byte(second)}
}

func connect(t *testing.T, a *snmptest.Agent) net.Conn {
	t.Helper()
	at, err := a.Start("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Close)
	conn, err := net.Dial("udp", at.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

func open(t *testing.T, a *snmptest.Agent, u snmp.User) *snmp.Client {
	t.Helper()
	c, err := snmp.Discover(t.Context(), connect(t, a))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Login(u); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestAnswersOfADevice(t *testing.T) {
	for _, auth := range append([]string{""}, snmp.AuthNames()...) {
		t.Run(auth, func(t *testing.T) {
			a, u := honest(), user()
			a.Auth, u.Auth = auth, auth
			c := open(t, a, u)
			if string(c.Engine()) != string(a.Engine) {
				t.Errorf("engine %x", c.Engine())
			}
			got, err := c.Get(t.Context(), descr, snmp.MustOID("1.3.6.1.2.1.1.2.0"), snmp.MustOID("1.3.6.1.2.1.1.7.0"), snmp.MustOID("1.3.6.1.4.1.1.0"))
			if err != nil {
				t.Fatal(err)
			}
			if string(got[0].Text) != "Example Router" || got[1].OID.String() != "1.3.6.1.4.1.99999.1" || got[2].Num != -129 || got[3].Kind != snmp.Missing {
				t.Errorf("got %+v", got)
			}
			var rows []string
			if err := c.Walk(t.Context(), snmp.MustOID("1.3.6.1.2.1.47.1.1.1.1.5"), 10, func(v snmp.Var) bool {
				rows = append(rows, fmt.Sprintf("%s=%d", v.Name, v.Num))
				return true
			}); err != nil {
				t.Fatal(err)
			}
			if len(rows) != 3 || rows[2] != "1.3.6.1.2.1.47.1.1.1.1.5.300=9" {
				t.Errorf("rows %v", rows)
			}
		})
	}
}

// A device whose clock is not known at first says it in a report with a right checksum.
func TestTheClockOfADevice(t *testing.T) {
	a := honest()
	a.AskTime = true
	c := open(t, a, user())
	if _, err := c.Get(t.Context(), descr); err != nil {
		t.Fatal(err)
	}
	if _, refused := a.Asked(); refused != 0 {
		t.Errorf("%d refused logins", refused)
	}
}

// One login attempt per scan: a wrong secret is used once, and a device that is silent
// after the first question gets it once.
func TestOneAttempt(t *testing.T) {
	for name, change := range map[string]func(*snmp.User){
		"user":           func(u *snmp.User) { u.Name = "somebody" },
		"first secret":   func(u *snmp.User) { u.AuthSecret = []byte("PVS-MARKER-7431-wrong") },
		"second secret":  func(u *snmp.User) { u.PrivacySecret = []byte("PVS-MARKER-7431-wrong") },
		"other checksum": func(u *snmp.User) { u.Auth = "sha512" },
	} {
		t.Run(name, func(t *testing.T) {
			a, u := honest(), user()
			change(&u)
			c := open(t, a, u)
			_, err := c.Get(t.Context(), descr)
			if !errors.Is(err, snmp.ErrRefused) {
				t.Fatalf("got %v", err)
			}
			if strings.Contains(err.Error(), "MARKER") {
				t.Errorf("a secret stands in the error: %v", err)
			}
			if _, refused := a.Asked(); refused != 1 {
				t.Errorf("%d attempts", refused)
			}
		})
	}
	t.Run("silence", func(t *testing.T) {
		a := honest()
		var questions atomic.Int32
		a.Intercept = func(byte, []string) bool { questions.Add(1); return true }
		c := open(t, a, user())
		ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
		defer cancel()
		if _, err := c.Get(ctx, descr); !errors.Is(err, snmp.ErrSilent) || questions.Load() != 1 {
			t.Errorf("%v after %d questions", err, questions.Load())
		}
	})
}

// A device that lies. None of these answers may be taken, and none may hold the scan up.
func TestADeviceThatLies(t *testing.T) {
	entities := snmp.MustOID("1.3.6.1.2.1.47.1.1.1.1.5")
	for _, c := range []struct {
		name  string
		lie   func(*snmptest.Agent)
		walk  bool
		wants error // nil: any
	}{
		{"a table without an end", func(a *snmptest.Agent) { a.Endless = entities.String() }, true, snmp.ErrLimit},
		{"a table that goes in a circle", func(a *snmptest.Agent) { a.Circle = entities.String() }, true, nil},
		{"another engine in the answer", func(a *snmptest.Agent) { a.OtherID = []byte("other") }, false, snmp.ErrSilent},
		{"no checksum", func(a *snmptest.Agent) { a.Unsealed = true }, false, snmp.ErrSilent},
		{"a wrong checksum", func(a *snmptest.Agent) { a.OtherSum = true }, false, snmp.ErrSilent},
		{"an answer from an hour ago", func(a *snmptest.Agent) { a.OldTime = true }, false, snmp.ErrSilent},
		{"slower than anybody waits", func(a *snmptest.Agent) { a.Delay = 700 * time.Millisecond }, false, snmp.ErrSilent},
		{"nonsense without an end", func(a *snmptest.Agent) { a.Strays = 100 }, false, snmp.ErrLimit},
		{"an error in place of an answer", func(a *snmptest.Agent) { a.Status = 5 }, false, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			a := honest()
			// The question for the engine id is answered honestly, or nothing begins.
			conn := connect(t, a)
			client, err := snmp.Discover(t.Context(), conn)
			if err != nil {
				t.Fatal(err)
			}
			a.Change(c.lie)
			if err := client.Login(user()); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
			defer cancel()
			start := time.Now()
			if c.walk {
				err = client.Walk(t.Context(), entities, 100, func(snmp.Var) bool { return true })
			} else {
				_, err = client.Get(ctx, descr)
			}
			if err == nil || c.wants != nil && !errors.Is(err, c.wants) {
				t.Errorf("got %v, want %v", err, c.wants)
			}
			if d := time.Since(start); d > 3*time.Second {
				t.Errorf("it took %s", d)
			}
		})
	}
}

// Every single changed bit of an answer makes it no answer: the checksum is over all of it.
func TestAChangedAnswer(t *testing.T) {
	a := honest()
	at, long := -1, 0
	a.Mangle = func(p []byte) []byte {
		if long = len(p); at >= 0 && at < len(p) {
			p[at] ^= 0x10
		}
		return p
	}
	conn := connect(t, a)
	for place := -1; place < 200; place += 7 {
		a.Change(func(*snmptest.Agent) { at = -1 })
		c, err := snmp.Discover(t.Context(), conn)
		if err != nil {
			t.Fatal(err)
		}
		if err := c.Login(user()); err != nil {
			t.Fatal(err)
		}
		a.Change(func(*snmptest.Agent) { at = place })
		ctx, cancel := context.WithTimeout(t.Context(), 60*time.Millisecond)
		got, err := c.Get(ctx, descr)
		cancel()
		var changed bool
		a.Change(func(*snmptest.Agent) { changed = place >= 0 && place < long })
		if changed == (err == nil) {
			t.Errorf("changed at %d: %v, %v", place, got, err)
		}
	}
}

func TestNoEngine(t *testing.T) {
	for name, engine := range map[string][]byte{"too short": {1, 2}, "too long": make([]byte, 33), "none": nil} {
		a := honest()
		a.Engine = engine
		if _, err := snmp.Discover(t.Context(), connect(t, a)); !errors.Is(err, snmp.ErrEngine) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestWhatAUserNeeds(t *testing.T) {
	c, err := snmp.Discover(t.Context(), connect(t, honest()))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Get(t.Context(), descr); err == nil {
		t.Error("a question without a user")
	}
	for name, change := range map[string]func(*snmp.User){
		"no name":              func(u *snmp.User) { u.Name = "" },
		"no encryption":        func(u *snmp.User) { u.PrivacySecret = nil },
		"no checksum":          func(u *snmp.User) { u.AuthSecret = nil },
		"a short secret":       func(u *snmp.User) { u.AuthSecret = []byte("1234567") },
		"md5":                  func(u *snmp.User) { u.Auth = "md5" },
		"des":                  func(u *snmp.User) { u.Privacy = "des" },
		"none as the checksum": func(u *snmp.User) { u.Auth = "none" },
	} {
		u := user()
		change(&u)
		if err := c.Login(u); err == nil || strings.Contains(err.Error(), "MARKER") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The promise of the package, checked in its text and in what it sends: no SetRequest, no
// trap and no older version.
func TestOnlyReadingPDUs(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) < 3 {
		t.Fatal(files, err)
	}
	comment := regexp.MustCompile(`(?m)//.*$`)
	other := regexp.MustCompile(`(?i)0xa[13-467]\b|setrequest|\btrap\b|community|"public"|gosnmp|version ?[12]c?\b`)
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if hit := other.FindString(comment.ReplaceAllString(string(raw), "")); hit != "" {
			t.Errorf("%s has %q", f, hit)
		}
	}
	a := honest()
	c := open(t, a, user())
	c.Get(t.Context(), descr)
	c.Walk(t.Context(), snmp.MustOID("1.3.6.1.2.1.47"), 100, func(snmp.Var) bool { return true })
	asked, _ := a.Asked()
	if len(asked) < 3 {
		t.Fatalf("asked %v", asked)
	}
	for _, q := range asked {
		if q.PDU != 0xA0 && q.PDU != 0xA5 {
			t.Errorf("a message of the kind %x", q.PDU)
		}
	}
}
