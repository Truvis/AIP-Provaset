package collect

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// The options for a caller that holds the key, decides about the host key
// and opens the connection itself. These tests go through Open.

// serveTCP runs a test server behind a dial function, without a listener.
func (s *testSSHServer) dialer(t *testing.T) func(context.Context, string, string) (net.Conn, error) {
	return func(context.Context, string, string) (net.Conn, error) {
		client, server := socketPair(t)
		go s.serve(server)
		return client, nil
	}
}

const hookTarget = "ssh://scan@host.example.com:2222"

func trust(keys ...ssh.PublicKey) func(context.Context, string, string, []byte) error {
	return func(_ context.Context, _, keyType string, key []byte) error {
		for _, k := range keys {
			if keyType == k.Type() && bytes.Equal(key, k.Marshal()) {
				return nil
			}
		}
		return errors.New("not this key")
	}
}

func TestOpenWithSigner(t *testing.T) {
	// A key file that does not exist and no agent: neither may be looked at.
	t.Setenv("SSH_AUTH_SOCK", "")
	missing := filepath.Join(t.TempDir(), "missing")
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	rs, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	for name, key := range map[string]crypto.Signer{"ed25519": ed, "rsa": rs, "ecdsa": ec} {
		t.Run(name, func(t *testing.T) {
			pub, err := ssh.NewPublicKey(key.Public())
			if err != nil {
				t.Fatal(err)
			}
			host := newSigner(t)
			srv := &testSSHServer{hostKeys: []ssh.Signer{host}, authorized: pub}
			opts := OpenOptions{SSHSigner: key, SSHKeyFile: missing, SSHKnownHostsFile: missing, SSHHostKey: trust(host.PublicKey()), Dial: srv.dialer(t)}
			tr, err := Open(hookTarget, opts)
			if err != nil {
				t.Fatal(err)
			}
			defer tr.Close()
			res, err := tr.Run(context.Background(), []string{"echo", "hi"}, 5*time.Second)
			if err != nil || string(res.Stdout) != "hi\n" {
				t.Errorf("run: %+v %v", res, err)
			}

			opts.SSHSigner = other
			if tr, err := Open(hookTarget, opts); err == nil {
				tr.Close()
				t.Error("a key that the server does not know was accepted")
			}
		})
	}
}

// TestOpenAsksForTheHostKey: a refused host key ends the connection before
// the server hears of the user or of a key.
func TestOpenAsksForTheHostKey(t *testing.T) {
	host := newSigner(t)
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	refused := errors.New("nobody has approved this key")
	asked := make(chan string, 1)
	tried := make(chan bool, 1)
	dial := func(context.Context, string, string) (net.Conn, error) {
		client, server := socketPair(t)
		go func() {
			cfg := &ssh.ServerConfig{PublicKeyCallback: func(c ssh.ConnMetadata, _ ssh.PublicKey) (*ssh.Permissions, error) {
				asked <- c.User()
				return nil, errors.New("no")
			}}
			cfg.AddHostKey(host)
			_, _, _, err := ssh.NewServerConn(server, cfg)
			tried <- err != nil
		}()
		return client, nil
	}
	var seen []string
	tr, err := Open(hookTarget, OpenOptions{SSHSigner: key, Dial: dial, SSHHostKey: func(ctx context.Context, hostPort, keyType string, wire []byte) error {
		if _, ok := ctx.Deadline(); !ok {
			t.Error("the check has no time limit")
		}
		if !bytes.Equal(wire, host.PublicKey().Marshal()) {
			t.Error("the check got another key")
		}
		seen = append(seen, hostPort+" "+keyType)
		return refused
	}})
	if err == nil {
		tr.Close()
		t.Fatal("a refused host key was accepted")
	}
	if !errors.Is(err, refused) {
		t.Errorf("the error of the caller is lost: %v", err)
	}
	if !strings.Contains(err.Error(), ssh.FingerprintSHA256(host.PublicKey())) {
		t.Errorf("the message does not name the key: %v", err)
	}
	if !slices.Equal(seen, []string{"host.example.com:2222 ssh-ed25519"}) {
		t.Errorf("the check was called with %q", seen)
	}
	<-tried
	select {
	case user := <-asked:
		t.Errorf("the server was told about user %q", user)
	default:
	}
}

func TestOpenAsksForTheKeyTypeOnRecord(t *testing.T) {
	ed, rs := newSigner(t), newRSASigner(t)
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	srv := &testSSHServer{hostKeys: []ssh.Signer{ed, rs}}
	for _, tc := range []struct {
		types []string
		want  string
	}{{nil, "ssh-ed25519"}, {[]string{"ssh-rsa"}, "ssh-rsa"}, {[]string{"ssh-ed25519"}, "ssh-ed25519"}, {[]string{"ssh-rsa", "ssh-ed25519"}, "ssh-rsa"}} {
		got := ""
		tr, err := Open(hookTarget, OpenOptions{SSHSigner: key, SSHHostKeyTypes: tc.types, Dial: srv.dialer(t),
			SSHHostKey: func(_ context.Context, _, keyType string, _ []byte) error { got = keyType; return nil }})
		if err != nil {
			t.Errorf("%v: %v", tc.types, err)
			continue
		}
		tr.Close()
		if got != tc.want {
			t.Errorf("asked for %v and got a key of type %s, want %s", tc.types, got, tc.want)
		}
	}
	// A type that the server does not have is a refusal and not another key.
	only := &testSSHServer{hostKeys: []ssh.Signer{rs}}
	if tr, err := Open(hookTarget, OpenOptions{SSHSigner: key, SSHHostKeyTypes: []string{"ssh-ed25519"}, Dial: only.dialer(t),
		SSHHostKey: func(context.Context, string, string, []byte) error { return nil }}); err == nil {
		tr.Close()
		t.Error("the server showed a key of a type that was not asked for")
	}
}

// TestOpenAsksForNoHostCertificate: the caller compares plain keys, so a
// server that has a certificate too must show the key.
func TestOpenAsksForNoHostCertificate(t *testing.T) {
	host, ca := newSigner(t), newSigner(t)
	cert := &ssh.Certificate{Key: host.PublicKey(), CertType: ssh.HostCert, ValidPrincipals: []string{"host.example.com"}, ValidBefore: ssh.CertTimeInfinity}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	withCert, err := ssh.NewCertSigner(cert, host)
	if err != nil {
		t.Fatal(err)
	}
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	srv := &testSSHServer{hostKeys: []ssh.Signer{withCert, host}}
	tr, err := Open(hookTarget, OpenOptions{SSHSigner: key, SSHHostKey: trust(host.PublicKey()), Dial: srv.dialer(t)})
	if err != nil {
		t.Fatal(err)
	}
	tr.Close()
}

func TestOpenRefusesContradictions(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	yes := func(context.Context, string, string, []byte) error { return nil }
	dial := func(context.Context, string, string) (net.Conn, error) {
		t.Error("a connection was opened")
		return nil, errors.New("no")
	}
	for name, tc := range map[string]struct {
		opts OpenOptions
		want string
	}{
		"check and no check":          {OpenOptions{SSHSigner: key, SSHHostKey: yes, SSHInsecureHostKey: true}, "contradict"},
		"neither":                     {OpenOptions{SSHSigner: key}, "known_hosts"},
		"types without a check":       {OpenOptions{SSHSigner: key, SSHHostKeyTypes: []string{"ssh-rsa"}, SSHInsecureHostKey: true}, "no effect"},
		"a type that is no key":       {OpenOptions{SSHSigner: key, SSHHostKey: yes, SSHHostKeyTypes: []string{"none"}}, "not a type"},
		"a certificate as a type":     {OpenOptions{SSHSigner: key, SSHHostKey: yes, SSHHostKeyTypes: []string{ssh.CertAlgoED25519v01}}, "not a type"},
		"a signer that ssh cannot do": {OpenOptions{SSHSigner: oddSigner{}, SSHHostKey: yes}, "ssh key"},
	} {
		var warnings bytes.Buffer
		tc.opts.Dial, tc.opts.Warn = dial, &warnings
		tr, err := Open(hookTarget, tc.opts)
		if err == nil {
			tr.Close()
		}
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
}

type oddSigner struct{}

func (oddSigner) Public() crypto.PublicKey { return struct{ x int }{} }
func (oddSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("no")
}

func TestOpenDials(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	refused := errors.New("10.0.0.1 is in no allowed network")
	var got []string
	opts := OpenOptions{SSHSigner: key, SSHHostKey: trust(), ConnectTimeout: 50 * time.Millisecond}
	opts.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		got = append(got, network+" "+address)
		return nil, refused
	}
	if _, err := Open("ssh://scan@[2001:db8::1]", opts); !errors.Is(err, refused) {
		t.Errorf("the reason is lost: %v", err)
	}
	if !slices.Equal(got, []string{"tcp [2001:db8::1]:22"}) {
		t.Errorf("dialled %q", got)
	}
	// The time for the connection ends the dial function.
	opts.Dial = func(ctx context.Context, _, _ string) (net.Conn, error) {
		<-ctx.Done()
		return nil, fmt.Errorf("given up: %w", ctx.Err())
	}
	if _, err := Open(hookTarget, opts); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("a dial that hangs: %v", err)
	}
	opts.Dial = func(context.Context, string, string) (net.Conn, error) { return nil, nil }
	if _, err := Open(hookTarget, opts); err == nil {
		t.Error("no connection and no error was taken for a connection")
	}
}
