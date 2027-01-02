package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"provaset/internal/console/demo"
)

type output struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (o *output) Write(p []byte) (int, error) { o.mu.Lock(); defer o.mu.Unlock(); return o.b.Write(p) }
func (o *output) String() string              { o.mu.Lock(); defer o.mu.Unlock(); return o.b.String() }

// start runs the command and gives a browser for it. The name localhost can have two addresses,
// and the command listens on one.
func start(t *testing.T, args ...string) (base string, client *http.Client, end func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	out := &output{}
	done := make(chan error, 1)
	go func() { done <- run(ctx, append([]string{"--port", "0"}, args...), out) }()
	for range 200 {
		if base = regexp.MustCompile(`http://localhost:\d+`).FindString(out.String()); base != "" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if base == "" {
		cancel()
		t.Fatalf("it did not start: %v %s", <-done, out)
	}
	address, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client = &http.Client{Jar: jar, Transport: &http.Transport{DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", address.Port()))
	}}}
	return base, client, func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
}

func read(t *testing.T, client *http.Client, address string) string {
	t.Helper()
	resp, err := client.Get(address)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || !strings.Contains(string(body), demo.Notice) {
		t.Errorf("%s: status %d, and the page does not say that its data is invented: %v", address, resp.StatusCode, err)
	}
	return string(body)
}

func TestRun(t *testing.T) {
	base, client, end := start(t)
	read(t, client, base+"/findings")
	end()
}

// The pictures of the README say what is true: no person has read a check or approved version
// data. The option holds for a whole program, so this is one of its own.
func TestPictures(t *testing.T) {
	if os.Getenv("PROVASET_TEST_PICTURES") == "" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestPictures$")
		cmd.Env = append(os.Environ(), "PROVASET_TEST_PICTURES=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return
	}
	base, client, end := start(t, "--pictures")
	defer end()
	open := func(size, next string) string { return base + "/demo/open?size=" + size + "&as=j.hale&next=" + next }
	content := read(t, client, open("500", "/settings/content"))
	for _, want := range []string{"Nobody yet", "None yet"} {
		if !strings.Contains(content, want) {
			t.Errorf("the page of the content does not say %q", want)
		}
	}
	list := read(t, client, open("1", "/vulnerabilities"))
	kernel := regexp.MustCompile(`/vulnerabilities/[A-Za-z0-9_-]{20,}`).FindString(list)
	if kernel == "" {
		t.Fatal("the list has no kernel")
	}
	one := read(t, client, base+kernel)
	for _, want := range []string{"105 of 976 CVEs", "6.12.122-1", "Made automatically, not reviewed"} {
		if !strings.Contains(regexp.MustCompile(`<[^>]*>`).ReplaceAllString(one, ""), want) {
			t.Errorf("the page of the kernel does not say %q", want)
		}
	}
	for name, page := range map[string]string{"content": content, "kernel": one} {
		if strings.Contains(page, "A person has read") || strings.Contains(page, "R. Lindqvist") {
			t.Errorf("%s: a person has read or approved something", name)
		}
	}
}

func TestNoOtherAddress(t *testing.T) {
	for _, args := range [][]string{{"0.0.0.0:8041"}, {"--listen", "0.0.0.0"}, {"--port", "70000"}} {
		if err := run(t.Context(), args, io.Discard); err == nil {
			t.Errorf("%q was taken", args)
		}
	}
}
