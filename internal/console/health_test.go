package console

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
)

func TestHealth(t *testing.T) {
	for name, change := range map[string]func(*Config){
		"self-signed certificate": func(*Config) {},
		"plain HTTP":              func(c *Config) { c.Server.PublicURL.Scheme = "http" },
		// A name in public_url that leads nowhere, and a proxy that is another
		// machine: the question goes to the listener itself.
		"behind a proxy": func(c *Config) {
			c.Server.PublicURL.Host = "scan.example.invalid"
			c.Server.BehindProxy, c.Server.TrustedProxies = true, []netip.Prefix{netip.MustParsePrefix("192.0.2.7/32")}
		},
	} {
		t.Run(name, func(t *testing.T) {
			_, cfg := environment(t)
			change(cfg)
			r := run(t, cfg, nil)
			asked := *cfg
			asked.Server.Listen = r.addr
			if err := Health(context.Background(), &asked); err != nil {
				t.Errorf("a console that works: %v", err)
			}
			if strings.Contains(r.log.String(), "/healthz") {
				t.Error("each question of the health check is in the log")
			}
			r.stop()
			if err := r.wait(t); err != nil {
				t.Error(err)
			}
			if err := Health(context.Background(), &asked); err == nil || !strings.Contains(err.Error(), "does not answer") {
				t.Errorf("a console that has ended: %v", err)
			}
		})
	}
}

// TestHealthChecksTheCertificate: another program on the port is not the
// console, and a renewed certificate needs a restart.
func TestHealthChecksTheCertificate(t *testing.T) {
	_, cfg := environment(t)
	r := run(t, cfg, nil)
	asked := *cfg
	asked.Server.Listen = r.addr
	certPEM, _, err := selfSign([]string{"localhost"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(selfSignedFile(cfg), certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Health(context.Background(), &asked); err == nil || !strings.Contains(err.Error(), "another certificate") {
		t.Errorf("another certificate: %v", err)
	}
	if err := os.WriteFile(selfSignedFile(cfg), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Health(context.Background(), &asked); err == nil || !strings.Contains(err.Error(), "no certificate") {
		t.Errorf("no certificate: %v", err)
	}
}

func TestHealthAnswers(t *testing.T) {
	_, cfg := environment(t)
	cfg.Server.PublicURL.Scheme = "http"
	for name, tc := range map[string]struct {
		status int
		body   string
		header string
		want   string
	}{
		"ok":                    {200, "ok\n", "", ""},
		"unavailable":           {503, "unavailable\n", "", "status 503"},
		"another program":       {200, "<html>welcome", "", "status 200"},
		"sent somewhere else":   {302, "", "/other", "status 302"},
		"a long wrong document": {200, "ok" + strings.Repeat("x", 1000), "", "status 200"},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/healthz" || r.Method != "GET" {
				t.Errorf("%s: asked for %s %s", name, r.Method, r.URL.Path)
			}
			if tc.header != "" {
				w.Header().Set("Location", tc.header)
			}
			w.WriteHeader(tc.status)
			w.Write([]byte(tc.body))
		}))
		cfg.Server.Listen = srv.Listener.Addr().String()
		err := Health(context.Background(), cfg)
		srv.Close()
		if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
	// A proxy of the environment is for the content source.
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	cfg.Server.Listen = ln.Addr().String()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := Health(ctx, cfg); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("a console that accepts and says nothing: %v", err)
	}
}

func TestHealthAddress(t *testing.T) {
	for listen, want := range map[string]string{
		"127.0.0.1:8443": "127.0.0.1:8443", "0.0.0.0:8443": "127.0.0.1:8443", ":8443": "127.0.0.1:8443", "[::]:8443": "[::1]:8443",
		"10.0.0.5:443": "10.0.0.5:443", "[::1]:8443": "[::1]:8443",
	} {
		if got, err := healthAddress(listen); err != nil || got != want {
			t.Errorf("%s: %s %v, want %s", listen, got, err, want)
		}
	}
	if _, err := healthAddress("x"); err == nil {
		t.Error("an address without a port")
	}
}
