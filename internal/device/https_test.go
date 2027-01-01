package device

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

const password = mark + "-password-of-one-device"

// member answers as a device with an account does. token is what the login gives.
func member(token, path, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user, pass, basic := r.BasicAuth()
		in := basic && user == "provaset" && pass == password
		w.Header().Set("Content-Type", "application/json")
		switch {
		case token != "" && strings.HasSuffix(r.URL.Path, "/auth/generatetoken") && r.Method == "POST" && in:
			w.Header().Set("X-auth-access-token", token)
			w.Header().Set("X-auth-refresh-token", mark+"-refresh")
			w.WriteHeader(204)
		case token == "" && in && r.URL.Path == path, token != "" && r.Header.Get("X-auth-access-token") == token && r.URL.Path == path:
			io.WriteString(w, body)
		default:
			w.WriteHeader(401)
			io.WriteString(w, `{"error":"`+mark+`"}`)
		}
	}
}

func passwordAccess(p *page) Access {
	return Access{Keys: []string{p.pin()}, Password: NewSecret([]byte(password))}
}

func TestDevicesWithAPassword(t *testing.T) {
	const ping, fmc = "/api/v2/ping", "/api/fmc_platform/v1/info/serverversion"
	for _, c := range []struct {
		name, scheme, token, path, body string
		system, version, build, model   string
		why, hotfixes                   string
	}{
		{"EPMM, the example of the documentation", "api+epmm", "", ping, `{"results":{"apiVersion":2,"vspVersion":"VSP 8.0.0.0 Build 1 "}}`, "ivanti-epmm", "8.0.0.0", "1", "", "", "a file"},
		{"EPMM of today", "api+epmm", "", ping, `{"results":{"apiVersion":2,"vspVersion":"VSP 12.5.0.1 Build 12 "}}`, "ivanti-epmm", "12.5.0.1", "12", "", "", "a file"},
		{"EPMM in another form", "api+epmm", "", ping, `{"results":{"vspVersion":"VSP next"}}`, "ivanti-epmm", "", "", "", "does not know this form", "a file"},
		{"Management Center, the example of the maker", "api+fmc", mark + "-token", fmc,
			`{"links":{"self":"https://192.0.2.1/"},"items":[{"serverVersion":"7.1.0 (build 90)","geoVersion":"2022-05-09-001","vdbVersion":"build 354 ( 2022-04-27 19:39:56 )","serialNumber":"` + mark + `","type":"ServerVersion"}]}`,
			"fmc", "7.1.0", "90", "", "", "does not tell"},
		{"Management Center with a hotfix", "api+fmc", mark + "-token", fmc,
			`{"items":[{"hostname":"` + mark + `","latestHotfix":"Hotfix_Test","model":"Cisco Secure Firewall Management Center for VMware","serverVersion":"7.7.10 (build 3027)"}]}`,
			"fmc", "7.7.10", "3027", "Cisco Secure Firewall Management Center for VMware", "", "Hotfix_Test"},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := serve(t, member(c.token, c.path, c.body))
			f, warnings, err := readPage(t.Context(), t, strings.Replace(p.at(c.scheme), "://", "://provaset@", 1), passwordAccess(p))
			if err != nil {
				t.Fatal(err)
			}
			if f.Device.System != c.system || f.OS.VersionID != c.version || f.Device.Build != c.build || f.Device.Model != c.model || !f.Device.Approved || f.Device.Hotfixes != nil {
				t.Errorf("%+v, version %q", f.Device, f.OS.VersionID)
			}
			if !strings.Contains(reason(f, "device.version"), c.why) || !strings.Contains(reason(f, "device.hotfixes"), c.hotfixes) {
				t.Errorf("unknown %v", f.Unknown)
			}
			if text := dump(t, f) + warnings; strings.Contains(text, mark) {
				t.Errorf("a marked text came through: %s", text)
			}
			asked, heads := p.seen()
			sent := 0
			for _, h := range heads {
				if h.Get("Authorization") != "" {
					sent++
				}
			}
			if len(asked) != len(webWays[c.scheme].steps) || sent != 1 {
				t.Errorf("the password was sent %d times: %q", sent, asked)
			}
		})
	}
}

func TestNoPasswordWithoutAnApproval(t *testing.T) {
	at := func(p *page) string { return strings.Replace(p.at("api+epmm"), "://", "://provaset@", 1) }
	good := member("", "/api/v2/ping", `{"results":{"vspVersion":"VSP 12.5.0.1 Build 12"}}`)
	t.Run("nobody has approved it", func(t *testing.T) {
		p := serve(t, good)
		_, _, err := readPage(t.Context(), t, at(p), Access{Password: NewSecret([]byte(password))})
		var who *IdentityError
		if !errors.Is(err, ErrNotApproved) || !errors.As(err, &who) || who.Shown != p.pin() {
			t.Error(err)
		}
		if asked, _ := p.seen(); len(asked) != 0 {
			t.Errorf("asked %q", asked)
		}
	})
	t.Run("another certificate", func(t *testing.T) {
		p := serve(t, good)
		a := passwordAccess(p)
		a.Keys = []string{"sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}
		if _, _, err := readPage(t.Context(), t, at(p), a); !errors.Is(err, ErrChanged) {
			t.Error(err)
		}
		if asked, _ := p.seen(); len(asked) != 0 {
			t.Errorf("asked %q", asked)
		}
	})
	t.Run("a wrong password is used once", func(t *testing.T) {
		p := serve(t, good)
		a := passwordAccess(p)
		a.Password = NewSecret([]byte(mark + "-wrong-password"))
		_, _, err := readPage(t.Context(), t, at(p), a)
		if asked, _ := p.seen(); !errors.Is(err, ErrRefused) || len(asked) != 1 || strings.Contains(err.Error(), mark) {
			t.Errorf("%v, asked %q", err, asked)
		}
	})
	t.Run("no password is stored", func(t *testing.T) {
		p := serve(t, good)
		if _, _, err := readPage(t.Context(), t, at(p), Access{Keys: []string{p.pin()}}); err == nil {
			t.Error("no error")
		}
		if asked, _ := p.seen(); len(asked) != 0 {
			t.Errorf("asked %q", asked)
		}
	})
	t.Run("the device sends the scanner to another place", func(t *testing.T) {
		other := serve(t, good)
		p := serve(t, func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, other.URL+"/api/v2/ping", 307) })
		if _, _, err := readPage(t.Context(), t, at(p), passwordAccess(p)); err == nil {
			t.Error("no error")
		}
		if asked, _ := other.seen(); len(asked) != 0 {
			t.Errorf("the other place was asked %q", asked)
		}
	})
	t.Run("it closes the connection each time", func(t *testing.T) {
		p := serve(t, func(w http.ResponseWriter, _ *http.Request) {
			conn, _, _ := w.(http.Hijacker).Hijack()
			conn.Close()
		})
		if _, _, err := readPage(t.Context(), t, at(p), passwordAccess(p)); err == nil {
			t.Error("no error")
		}
		if asked, _ := p.seen(); len(asked) != 1 {
			t.Errorf("the password was sent %d times", len(asked))
		}
	})
}

func TestPasswordPagesThatLie(t *testing.T) {
	for name, answer := range map[string]http.HandlerFunc{
		"no JSON":             func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "<html>"+mark+"\x1b[2J") },
		"another form":        func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, `{"results":[1,2,3]}`) },
		"no version":          func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, `{"results":{}}`) },
		"brackets":            func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, strings.Repeat("[", 900000)) },
		"without an end":      func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, strings.Repeat(" ", 2<<20)) },
		"an error of its own": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500); io.WriteString(w, mark) },
		"not allowed":         func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(403) },
	} {
		t.Run(name, func(t *testing.T) {
			p := serve(t, answer)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			f, _, err := readPage(ctx, t, strings.Replace(p.at("api+epmm"), "://", "://provaset@", 1), passwordAccess(p))
			if err == nil || f != nil || strings.Contains(err.Error(), mark) || strings.ContainsAny(err.Error(), "\x1b") {
				t.Errorf("%v, %v", f, err)
			}
		})
	}
	t.Run("a login without a token", func(t *testing.T) {
		p := serve(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })
		if _, _, err := readPage(t.Context(), t, strings.Replace(p.at("api+fmc"), "://", "://provaset@", 1), passwordAccess(p)); err == nil {
			t.Error("no error")
		}
	})
}

// A device sends the password back in every place that the scanner repeats. The report and the
// log go to more people than the device.
func TestADeviceThatRepeatsThePassword(t *testing.T) {
	login := base64.StdEncoding.EncodeToString([]byte("provaset:" + password))
	raw := func(first string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			conn, _, _ := w.(http.Hijacker).Hijack()
			io.WriteString(conn, first)
			conn.Close()
		}
	}
	text := func(body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, body) }
	}
	fmc := func(body string) http.HandlerFunc {
		return member(mark[:4]+"-token", "/api/fmc_platform/v1/info/serverversion", body)
	}
	for name, c := range map[string]struct {
		way    string
		answer http.HandlerFunc
		says   string // of what the reader makes of it
	}{
		"as its version":              {"api+epmm", text(`{"results":{"vspVersion":"` + password + `"}}`), "for its version"},
		"in front of a good version":  {"api+epmm", text(`{"results":{"vspVersion":"12.5.0.1 Build ` + password + `"}}`), "12.5.0.1"},
		"behind a long text":          {"api+epmm", text(`{"results":{"vspVersion":"` + strings.Repeat("x", 45) + password + `"}}`), "for its version"},
		"as it stood in the question": {"api+epmm", text(`{"results":{"vspVersion":"` + login[:50] + `"}}`), "for its version"},
		"as its model":                {"api+fmc", fmc(`{"items":[{"serverVersion":"7.1.0 (build 90)","model":"FMC ` + password + `"}]}`), "FMC "},
		"as its hotfix":               {"api+fmc", fmc(`{"items":[{"serverVersion":"7.1.0 (build 90)","model":"FMC","latestHotfix":"` + password + `"}]}`), "the latest hotfix"},
		"in a broken answer":          {"api+epmm", raw("HTTP/1.1 " + password + " OK\r\n\r\n"), "malformed"},
		"in a broken header":          {"api+epmm", raw("HTTP/1.1 200 OK\r\n" + password + "\r\n\r\n"), "malformed"},
	} {
		t.Run(name, func(t *testing.T) {
			p := serve(t, c.answer)
			f, warned, err := readPage(t.Context(), t, strings.Replace(p.at(c.way), "://", "://provaset@", 1), passwordAccess(p))
			said := warned
			if err != nil {
				said += err.Error() + fmt.Sprintf("%+v", err)
			}
			if f != nil {
				said += strings.NewReplacer(`\u003c`, "<", `\u003e`, ">").Replace(dump(t, f))
			}
			if !strings.Contains(said, c.says) || !strings.Contains(said, secretText) {
				t.Errorf("it was not repeated at all: %s", said)
			}
			for i := range len(password) - leastRun {
				if strings.Contains(said, password[i:i+leastRun]) {
					t.Fatalf("a part of the password came out: %s", said)
				}
			}
			if strings.Contains(said, login[12:24]) {
				t.Errorf("the login came out: %s", said)
			}
		})
	}
	h := newHider([][]byte{[]byte("abcdefgh-abcdefXX")}, "u")
	for in, want := range map[string]string{
		"FortiGate-200E v7.4.4,build2662": "FortiGate-200E v7.4.4,build2662", "abcdefg": "abcdefg", "xabcdefghx": "x<secret>x", "abcdefgh-abcdefXXabcdefgh": "<secret><secret>", "": "",
	} {
		if got := h.text(in); got != want {
			t.Errorf("%q becomes %q", in, got)
		}
	}
}
