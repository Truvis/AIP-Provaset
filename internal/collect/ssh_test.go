package collect

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"errors"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"

	"provaset/internal/model"
)

// The SSH tests use no network. A server from golang.org/x/crypto/ssh runs
// in the test process and talks to the transport over a Unix socket pair.
// It executes each command line with the local /bin/sh, which is what an
// SSH server does with an exec request, so the quoting is checked by a real
// shell. All keys are generated at test time and never written to the
// repository.

func newSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func newRSASigner(t *testing.T) ssh.Signer {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

type testSSHServer struct {
	hostKeys   []ssh.Signer
	authorized ssh.PublicKey // nil accepts any client
	// silent accepts the session and never answers an exec request.
	silent bool
	// asRoot refuses signals and lets a command go on when its session is closed, as OpenSSH
	// does for root.
	asRoot bool

	mu    sync.Mutex
	execs []string
}

func (s *testSSHServer) commands() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string{}, s.execs...)
}

func (s *testSSHServer) serve(conn net.Conn) {
	cfg := &ssh.ServerConfig{}
	if s.authorized == nil {
		cfg.NoClientAuth = true
	} else {
		cfg.PublicKeyCallback = func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if bytes.Equal(key.Marshal(), s.authorized.Marshal()) {
				return nil, nil
			}
			return nil, errors.New("key not authorized")
		}
	}
	for _, k := range s.hostKeys {
		cfg.AddHostKey(k)
	}
	_, chans, reqs, err := ssh.NewServerConn(conn, cfg)
	if err != nil {
		conn.Close()
		return
	}
	go ssh.DiscardRequests(reqs)
	for newCh := range chans {
		if newCh.ChannelType() != "session" {
			newCh.Reject(ssh.UnknownChannelType, "session only")
			continue
		}
		ch, requests, err := newCh.Accept()
		if err != nil {
			continue
		}
		go s.session(ch, requests)
	}
}

func (s *testSSHServer) session(ch ssh.Channel, requests <-chan *ssh.Request) {
	defer ch.Close()
	var cmd *exec.Cmd
	finished := make(chan struct{})
	kill := func() {
		if cmd != nil && cmd.Process != nil && !s.asRoot {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
	}
	for {
		select {
		case <-finished:
			return
		case req, ok := <-requests:
			if !ok {
				kill()
				return
			}
			switch req.Type {
			case "exec":
				var payload struct{ Command string }
				if err := ssh.Unmarshal(req.Payload, &payload); err != nil || cmd != nil {
					req.Reply(false, nil)
					continue
				}
				s.mu.Lock()
				s.execs = append(s.execs, payload.Command)
				s.mu.Unlock()
				if s.silent {
					continue
				}
				cmd = exec.Command("/bin/sh", "-c", payload.Command)
				cmd.Stdout = ch
				cmd.Stderr = ch.Stderr()
				cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
				if err := cmd.Start(); err != nil {
					req.Reply(false, nil)
					return
				}
				req.Reply(true, nil)
				go func() {
					code := 0
					if err := cmd.Wait(); err != nil {
						code = 255
						var exit *exec.ExitError
						if errors.As(err, &exit) && exit.ExitCode() >= 0 {
							code = exit.ExitCode()
						}
					}
					ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{uint32(code)}))
					close(finished)
				}()
			case "signal":
				kill()
			default:
				if req.WantReply {
					req.Reply(false, nil)
				}
			}
		}
	}
}

func socketPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Skipf("socketpair: %v", err)
	}
	conns := make([]net.Conn, 2)
	for i, fd := range fds {
		f := os.NewFile(uintptr(fd), "socketpair")
		c, err := net.FileConn(f)
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
		conns[i] = c
	}
	return conns[0], conns[1]
}

var testSSHTarget = sshTarget{user: "scan", host: "host.example.com", port: "22"}

// writeKnownHosts writes a known_hosts file with the given lines.
func writeKnownHosts(t *testing.T, lines ...string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// dialTest connects the transport to a test server. The error is the one
// connectSSH returns.
func dialTest(t *testing.T, srv *testSSHServer, target sshTarget, opts OpenOptions) (*sshTransport, error) {
	t.Helper()
	if opts.SSHKeyFile == "" {
		// The agent path needs a socket. Tests that do not care about
		// client authentication use a throwaway key file.
		opts.SSHKeyFile = writeKeyFile(t, "")
	}
	if opts.ConnectTimeout == 0 {
		opts.ConnectTimeout = 5 * time.Second
	}
	cfg, closer, err := sshClientConfig(target, opts)
	if err != nil {
		return nil, err
	}
	if closer != nil {
		t.Cleanup(func() { closer.Close() })
	}
	client, server := socketPair(t)
	go srv.serve(server)
	tr, err := connectSSH(client, target, cfg)
	if err != nil {
		return nil, err
	}
	t.Cleanup(func() { tr.Close() })
	return tr, nil
}

// writeKeyFile generates a client key and writes it in OpenSSH format, with
// a passphrase when one is given.
func writeKeyFile(t *testing.T, passphrase string) string {
	t.Helper()
	path, _ := writeKeyFilePub(t, passphrase)
	return path
}

func writeKeyFilePub(t *testing.T, passphrase string) (string, ssh.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var block *pem.Block
	if passphrase == "" {
		block, err = ssh.MarshalPrivateKey(priv, "")
	} else {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(priv, "", []byte(passphrase))
	}
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "id_test")
	if err := os.WriteFile(p, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return p, sshPub
}

func TestParseSSHTarget(t *testing.T) {
	good := map[string]sshTarget{
		"ssh://scan@host.example.com":        {"scan", "host.example.com", "22"},
		"ssh://scan@host.example.com:2222":   {"scan", "host.example.com", "2222"},
		"ssh://scan@192.0.2.10":              {"scan", "192.0.2.10", "22"},
		"ssh://scan@[2001:db8::1]:2200":      {"scan", "2001:db8::1", "2200"},
		"ssh://svc.scan-1@host.example.com/": {"svc.scan-1", "host.example.com", "22"},
	}
	for target, want := range good {
		got, err := parseSSHTarget(target)
		if err != nil || got != want {
			t.Errorf("parseSSHTarget(%q) = %+v, %v, want %+v", target, got, err, want)
		}
	}
	if got := (sshTarget{"u", "h.example.com", "22"}).id(); got != "h.example.com" {
		t.Errorf("id = %q", got)
	}
	if got := (sshTarget{"u", "h.example.com", "2222"}).id(); got != "h.example.com:2222" {
		t.Errorf("id = %q", got)
	}
	bad := []string{
		"ssh://host.example.com",               // no user
		"ssh://@host.example.com",              // empty user
		"ssh://scan:secretpw@host.example.com", // password
		"ssh://scan@",                          // no host
		"ssh://scan@host.example.com:0",
		"ssh://scan@host.example.com:70000",
		"ssh://scan@host.example.com:22x",
		"ssh://scan@host.example.com/etc",
		"ssh://scan@host.example.com?x=1",
		"ssh://scan@host.example.com#frag",
		"ssh://scan@host;id",
		"ssh://scan@host name",
		"ssh://sc an@host.example.com",
		"ssh://scan@host.example.com\n",
		"ssh://scan@$(id)",
	}
	for _, target := range bad {
		got, err := parseSSHTarget(target)
		if !errors.Is(err, ErrUnsupportedTarget) {
			t.Errorf("parseSSHTarget(%q) = %+v, %v, want ErrUnsupportedTarget", target, got, err)
		}
		if err != nil && strings.Contains(err.Error(), "secretpw") {
			t.Errorf("error echoes the password: %v", err)
		}
	}
}

func TestSSHHostKeyPolicy(t *testing.T) {
	host := newSigner(t)
	other := newSigner(t)
	hostPort := testSSHTarget.hostPort()
	line := func(addr string, key ssh.PublicKey) string {
		return knownhosts.Line([]string{knownhosts.Normalize(addr)}, key)
	}
	check := func(t *testing.T, opts OpenOptions, hp string, key ssh.PublicKey) error {
		t.Helper()
		cb, _, err := hostKeyPolicy(opts, hp)
		if err != nil {
			t.Fatalf("hostKeyPolicy: %v", err)
		}
		// The address arguments are ignored on purpose: the check is
		// always against the name the user asked for.
		return cb("attacker.example.net:22", hostAddr("203.0.113.9:22"), key)
	}

	t.Run("known key is accepted", func(t *testing.T) {
		kh := writeKnownHosts(t, line(hostPort, host.PublicKey()))
		if err := check(t, OpenOptions{SSHKnownHostsFile: kh}, hostPort, host.PublicKey()); err != nil {
			t.Errorf("known key refused: %v", err)
		}
	})
	t.Run("different key is a mismatch", func(t *testing.T) {
		kh := writeKnownHosts(t, line(hostPort, host.PublicKey()))
		err := check(t, OpenOptions{SSHKnownHostsFile: kh}, hostPort, other.PublicKey())
		if !errors.Is(err, ErrHostKeyMismatch) {
			t.Errorf("err = %v, want ErrHostKeyMismatch", err)
		}
		if err != nil && !strings.Contains(err.Error(), ssh.FingerprintSHA256(other.PublicKey())) {
			t.Errorf("the message does not show the offered fingerprint: %v", err)
		}
	})
	t.Run("host without an entry is unknown", func(t *testing.T) {
		kh := writeKnownHosts(t, line("other.example.com:22", host.PublicKey()))
		err := check(t, OpenOptions{SSHKnownHostsFile: kh}, hostPort, host.PublicKey())
		if !errors.Is(err, ErrHostKeyUnknown) {
			t.Errorf("err = %v, want ErrHostKeyUnknown", err)
		}
	})
	t.Run("empty file knows nobody", func(t *testing.T) {
		kh := writeKnownHosts(t, "# no hosts yet")
		err := check(t, OpenOptions{SSHKnownHostsFile: kh}, hostPort, host.PublicKey())
		if !errors.Is(err, ErrHostKeyUnknown) {
			t.Errorf("err = %v, want ErrHostKeyUnknown", err)
		}
	})
	t.Run("revoked key is refused", func(t *testing.T) {
		kh := writeKnownHosts(t,
			line(hostPort, host.PublicKey()),
			"@revoked * "+strings.TrimSpace(string(ssh.MarshalAuthorizedKey(host.PublicKey()))))
		err := check(t, OpenOptions{SSHKnownHostsFile: kh}, hostPort, host.PublicKey())
		if !errors.Is(err, ErrHostKeyRevoked) {
			t.Errorf("err = %v, want ErrHostKeyRevoked", err)
		}
	})
	t.Run("hashed host names work", func(t *testing.T) {
		hashed := knownhosts.HashHostname(knownhosts.Normalize(hostPort))
		kh := writeKnownHosts(t, knownhosts.Line([]string{hashed}, host.PublicKey()))
		if err := check(t, OpenOptions{SSHKnownHostsFile: kh}, hostPort, host.PublicKey()); err != nil {
			t.Errorf("hashed entry refused: %v", err)
		}
		if err := check(t, OpenOptions{SSHKnownHostsFile: kh}, hostPort, other.PublicKey()); !errors.Is(err, ErrHostKeyMismatch) {
			t.Errorf("hashed entry, wrong key: %v", err)
		}
	})
	t.Run("entries are per port", func(t *testing.T) {
		kh := writeKnownHosts(t, line("host.example.com:2222", host.PublicKey()))
		if err := check(t, OpenOptions{SSHKnownHostsFile: kh}, "host.example.com:2222", host.PublicKey()); err != nil {
			t.Errorf("entry for port 2222 refused on port 2222: %v", err)
		}
		if err := check(t, OpenOptions{SSHKnownHostsFile: kh}, "host.example.com:22", host.PublicKey()); !errors.Is(err, ErrHostKeyUnknown) {
			t.Errorf("entry for port 2222 used for port 22: %v", err)
		}
	})
	t.Run("no file and not insecure is refused", func(t *testing.T) {
		if _, _, err := hostKeyPolicy(OpenOptions{}, hostPort); err == nil {
			t.Error("a connection without any host key check was allowed")
		}
		if _, _, err := hostKeyPolicy(OpenOptions{SSHKnownHostsFile: filepath.Join(t.TempDir(), "missing")}, hostPort); err == nil {
			t.Error("a missing known_hosts file was accepted")
		}
	})
	t.Run("insecure accepts any key and warns", func(t *testing.T) {
		var warn bytes.Buffer
		err := check(t, OpenOptions{SSHInsecureHostKey: true, Warn: &warn}, hostPort, other.PublicKey())
		if err != nil {
			t.Errorf("insecure mode refused a key: %v", err)
		}
		if !strings.Contains(warn.String(), "warning") || !strings.Contains(warn.String(), "host key checking is disabled") ||
			!strings.Contains(warn.String(), hostPort) {
			t.Errorf("warning = %q", warn.String())
		}
		// Without a writer the option still works and nothing panics.
		if _, _, err := hostKeyPolicy(OpenOptions{SSHInsecureHostKey: true}, hostPort); err != nil {
			t.Error(err)
		}
	})
	t.Run("algorithms follow the recorded key types", func(t *testing.T) {
		rsaKey := newRSASigner(t)
		kh := writeKnownHosts(t, line(hostPort, rsaKey.PublicKey()))
		_, algos, err := hostKeyPolicy(OpenOptions{SSHKnownHostsFile: kh}, hostPort)
		if err != nil {
			t.Fatal(err)
		}
		joined := strings.Join(algos, ",")
		if !strings.HasPrefix(joined, "rsa-sha2-512,rsa-sha2-256,ssh-rsa") || strings.Contains(joined, "ed25519") {
			t.Errorf("algorithms for an RSA entry: %v", algos)
		}
		kh = writeKnownHosts(t, line(hostPort, host.PublicKey()))
		_, algos, _ = hostKeyPolicy(OpenOptions{SSHKnownHostsFile: kh}, hostPort)
		if len(algos) == 0 || algos[0] != ssh.KeyAlgoED25519 {
			t.Errorf("algorithms for an Ed25519 entry: %v", algos)
		}
		kh = writeKnownHosts(t, line("other.example.com:22", host.PublicKey()))
		_, algos, _ = hostKeyPolicy(OpenOptions{SSHKnownHostsFile: kh}, hostPort)
		if algos != nil {
			t.Errorf("algorithms for a host without an entry: %v", algos)
		}
	})
}

func TestSSHConnectChecksHostKeyBeforeAnyCommand(t *testing.T) {
	host := newSigner(t)
	other := newSigner(t)
	hostPort := testSSHTarget.hostPort()

	t.Run("mismatch", func(t *testing.T) {
		srv := &testSSHServer{hostKeys: []ssh.Signer{host}}
		kh := writeKnownHosts(t, knownhosts.Line([]string{knownhosts.Normalize(hostPort)}, other.PublicKey()))
		tr, err := dialTest(t, srv, testSSHTarget, OpenOptions{SSHKnownHostsFile: kh})
		if !errors.Is(err, ErrHostKeyMismatch) || tr != nil {
			t.Fatalf("err = %v, want ErrHostKeyMismatch", err)
		}
		if n := len(srv.commands()); n != 0 {
			t.Errorf("%d commands reached a server with the wrong host key", n)
		}
	})
	t.Run("unknown host", func(t *testing.T) {
		srv := &testSSHServer{hostKeys: []ssh.Signer{host}}
		kh := writeKnownHosts(t, "# empty")
		_, err := dialTest(t, srv, testSSHTarget, OpenOptions{SSHKnownHostsFile: kh})
		if !errors.Is(err, ErrHostKeyUnknown) {
			t.Fatalf("err = %v, want ErrHostKeyUnknown", err)
		}
	})
	t.Run("server with two keys presents the recorded type", func(t *testing.T) {
		rsaKey := newRSASigner(t)
		srv := &testSSHServer{hostKeys: []ssh.Signer{host, rsaKey}}
		kh := writeKnownHosts(t, knownhosts.Line([]string{knownhosts.Normalize(hostPort)}, rsaKey.PublicKey()))
		if _, err := dialTest(t, srv, testSSHTarget, OpenOptions{SSHKnownHostsFile: kh}); err != nil {
			t.Fatalf("known RSA key refused on a server that also has an Ed25519 key: %v", err)
		}
	})
	t.Run("insecure connects and warns", func(t *testing.T) {
		srv := &testSSHServer{hostKeys: []ssh.Signer{host}}
		var warn bytes.Buffer
		tr, err := dialTest(t, srv, testSSHTarget, OpenOptions{SSHInsecureHostKey: true, Warn: &warn})
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(warn.String(), "host key checking is disabled") {
			t.Errorf("no warning: %q", warn.String())
		}
		if tr.Kind() != model.TransportSSH || tr.ID() != "host.example.com" || !tr.Live() {
			t.Errorf("kind %q id %q", tr.Kind(), tr.ID())
		}
	})
}

func TestSSHClientAuthentication(t *testing.T) {
	host := newSigner(t)
	kh := writeKnownHosts(t, knownhosts.Line([]string{knownhosts.Normalize(testSSHTarget.hostPort())}, host.PublicKey()))

	t.Run("key file", func(t *testing.T) {
		keyFile, pub := writeKeyFilePub(t, "")
		srv := &testSSHServer{hostKeys: []ssh.Signer{host}, authorized: pub}
		if _, err := dialTest(t, srv, testSSHTarget, OpenOptions{SSHKnownHostsFile: kh, SSHKeyFile: keyFile}); err != nil {
			t.Fatalf("authorized key refused: %v", err)
		}
	})
	t.Run("wrong key", func(t *testing.T) {
		_, pub := writeKeyFilePub(t, "")
		srv := &testSSHServer{hostKeys: []ssh.Signer{host}, authorized: pub}
		if _, err := dialTest(t, srv, testSSHTarget, OpenOptions{SSHKnownHostsFile: kh, SSHKeyFile: writeKeyFile(t, "")}); err == nil {
			t.Fatal("a key the server does not know was accepted")
		}
	})
	t.Run("encrypted key with passphrase from the environment", func(t *testing.T) {
		keyFile, pub := writeKeyFilePub(t, "correct horse")
		srv := &testSSHServer{hostKeys: []ssh.Signer{host}, authorized: pub}

		t.Setenv(PassphraseEnv, "")
		_, err := dialTest(t, srv, testSSHTarget, OpenOptions{SSHKnownHostsFile: kh, SSHKeyFile: keyFile})
		if err == nil || !strings.Contains(err.Error(), PassphraseEnv) {
			t.Fatalf("missing passphrase: %v", err)
		}
		t.Setenv(PassphraseEnv, "wrong")
		_, err = dialTest(t, srv, testSSHTarget, OpenOptions{SSHKnownHostsFile: kh, SSHKeyFile: keyFile})
		if err == nil || strings.Contains(err.Error(), "wrong") {
			t.Fatalf("wrong passphrase: %v", err)
		}
		t.Setenv(PassphraseEnv, "correct horse")
		if _, err := dialTest(t, srv, testSSHTarget, OpenOptions{SSHKnownHostsFile: kh, SSHKeyFile: keyFile}); err != nil {
			t.Fatalf("right passphrase: %v", err)
		}
	})
	t.Run("agent", func(t *testing.T) {
		// An in-process agent on a Unix socket in the test directory.
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		keyring := agent.NewKeyring()
		if err := keyring.Add(agent.AddedKey{PrivateKey: priv}); err != nil {
			t.Fatal(err)
		}
		dir, err := os.MkdirTemp("", "provaset-agent-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.RemoveAll(dir) })
		sock := filepath.Join(dir, "agent.sock")
		ln, err := net.Listen("unix", sock)
		if err != nil {
			t.Skipf("unix socket: %v", err)
		}
		t.Cleanup(func() { ln.Close() })
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				go agent.ServeAgent(keyring, conn)
			}
		}()
		t.Setenv("SSH_AUTH_SOCK", sock)
		sshPub, _ := ssh.NewPublicKey(pub)
		srv := &testSSHServer{hostKeys: []ssh.Signer{host}, authorized: sshPub}

		cfg, closer, err := sshClientConfig(testSSHTarget, OpenOptions{SSHKnownHostsFile: kh, ConnectTimeout: 5 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		defer closer.Close()
		client, server := socketPair(t)
		go srv.serve(server)
		tr, err := connectSSH(client, testSSHTarget, cfg)
		if err != nil {
			t.Fatalf("agent key refused: %v", err)
		}
		defer tr.Close()
		if res, err := tr.Run(bg, []string{"true"}, 10*time.Second); err != nil || res.ExitCode != 0 {
			t.Errorf("command after agent authentication: %v", err)
		}
	})
	t.Run("no key and no agent", func(t *testing.T) {
		t.Setenv("SSH_AUTH_SOCK", "")
		_, _, err := sshClientConfig(testSSHTarget, OpenOptions{SSHKnownHostsFile: kh})
		if err == nil || !strings.Contains(err.Error(), "SSH_AUTH_SOCK") {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("key file that is not a key", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "notakey")
		os.WriteFile(p, []byte("not a key"), 0o600)
		if _, _, err := sshClientConfig(testSSHTarget, OpenOptions{SSHKnownHostsFile: kh, SSHKeyFile: p}); err == nil {
			t.Error("garbage accepted as a key")
		}
	})
	t.Run("readable key file warns", func(t *testing.T) {
		keyFile := writeKeyFile(t, "")
		os.Chmod(keyFile, 0o644)
		var warn bytes.Buffer
		if _, _, err := sshClientConfig(testSSHTarget, OpenOptions{SSHKnownHostsFile: kh, SSHKeyFile: keyFile, Warn: &warn}); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(warn.String(), "readable by other users") {
			t.Errorf("warning = %q", warn.String())
		}
	})
}

// connectTest returns a transport connected to a fresh server with a
// matching known_hosts entry.
func connectTest(t *testing.T) (*sshTransport, *testSSHServer) {
	t.Helper()
	host := newSigner(t)
	srv := &testSSHServer{hostKeys: []ssh.Signer{host}}
	kh := writeKnownHosts(t, knownhosts.Line([]string{knownhosts.Normalize(testSSHTarget.hostPort())}, host.PublicKey()))
	tr, err := dialTest(t, srv, testSSHTarget, OpenOptions{SSHKnownHostsFile: kh})
	if err != nil {
		t.Fatal(err)
	}
	return tr, srv
}

func TestSSHRun(t *testing.T) {
	tr, srv := connectTest(t)

	// Shell metacharacters survive the remote shell as plain text.
	nasty := "a; echo INJECTED && `id` $(id) | cat 'q' \"d\" * ~ # \\"
	res, err := tr.Run(bg, []string{"printf", "%s", nasty}, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if string(res.Stdout) != nasty || res.ExitCode != 0 {
		t.Errorf("stdout = %q, exit %d", res.Stdout, res.ExitCode)
	}
	cmds := srv.commands()
	const env = "'env' 'LC_ALL=C' 'LANG=C' 'TZ=UTC' 'PATH=" + commandPath + "' "
	if len(cmds) != 2 || cmds[0] != env+"'timeout' '-s' 'KILL' '15' 'true'" || !strings.HasPrefix(cmds[1], env+"'timeout' '-s' 'KILL' '10' 'printf' '%s' '") {
		t.Errorf("command line sent: %q", cmds)
	}

	// Exit codes and stderr.
	res, err = tr.Run(bg, []string{"ls", "--", "/provaset-does-not-exist"}, 10*time.Second)
	if err != nil || res.ExitCode == 0 || !strings.Contains(string(res.Stderr), "No such file") {
		t.Errorf("failing command: %+v, %v", res, err)
	}
	// The fixed environment reaches the command.
	res, err = tr.Run(bg, []string{"env"}, 10*time.Second)
	if err != nil || !strings.Contains(string(res.Stdout), "LC_ALL=C\n") || !strings.Contains(string(res.Stdout), "PATH="+commandPath+"\n") {
		t.Errorf("environment: %v\n%s", err, res.Stdout)
	}
	// Missing command.
	if _, err = tr.Run(bg, []string{"provaset-no-such-command"}, 10*time.Second); !errors.Is(err, ErrCommandNotFound) {
		t.Errorf("missing command: %v", err)
	}
	// Timeout.
	start := time.Now()
	_, err = tr.Run(bg, []string{"sleep", "20"}, 300*time.Millisecond)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("timeout: %v", err)
	}
	if time.Since(start) > 8*time.Second {
		t.Errorf("timeout took %s", time.Since(start))
	}
	// Output cap: nothing partial comes back.
	res, err = tr.runCapped(bg, []string{"head", "-c", "200000", "/dev/zero"}, 1000)
	if !errors.Is(err, ErrTooLarge) || res != nil {
		t.Errorf("output cap: %v", err)
	}
	// Bad argv never reaches the server.
	before := len(srv.commands())
	for _, argv := range [][]string{{"printf", "a\nid"}, {"printf", "a\x00"}, {"x;id"}, nil} {
		if _, err := tr.Run(bg, argv, time.Second); !errors.Is(err, errInvalidArgv) {
			t.Errorf("Run(%q) = %v", argv, err)
		}
	}
	if len(srv.commands()) != before {
		t.Error("an invalid argv was sent to the server")
	}
	// The connection is still usable after all of that.
	if res, err := tr.Run(bg, []string{"true"}, 10*time.Second); err != nil || res.ExitCode != 0 {
		t.Errorf("after errors: %v", err)
	}
	// Cancelled context.
	ctx, cancel := context.WithCancel(bg)
	cancel()
	if _, err := tr.Run(ctx, []string{"true"}, time.Second); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: %v", err)
	}
	if err := tr.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	tr.Close()
}

// A server that never answers the exec request must not hold the caller
// longer than the command timeout or the context.
func TestSSHServerThatNeverAnswersExec(t *testing.T) {
	within := func(t *testing.T, limit time.Duration, f func() error) error {
		t.Helper()
		done := make(chan error, 1)
		go func() { done <- f() }()
		select {
		case err := <-done:
			return err
		case <-time.After(limit):
			t.Fatalf("the call was still waiting after %s", limit)
			return nil
		}
	}
	t.Run("command timeout", func(t *testing.T) {
		tr, srv := connectTest(t)
		srv.silent = true
		err := within(t, 5*time.Second, func() error {
			_, err := tr.Run(bg, []string{"true"}, 200*time.Millisecond)
			return err
		})
		if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "did not answer") {
			t.Errorf("Run = %v", err)
		}
		// The connection is gone, so the next command fails at once.
		start := time.Now()
		if _, err := tr.Run(bg, []string{"true"}, 10*time.Second); err == nil || time.Since(start) > 2*time.Second {
			t.Errorf("next command: %v after %s", err, time.Since(start))
		}
	})
	t.Run("cancelled context", func(t *testing.T) {
		tr, srv := connectTest(t)
		srv.silent = true
		ctx, cancel := context.WithTimeout(bg, 200*time.Millisecond)
		defer cancel()
		err := within(t, 5*time.Second, func() error {
			_, err := Collect(ctx, tr, nil)
			return err
		})
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("Collect = %v", err)
		}
	})
}

// File access over SSH uses stat, head, find and readlink on the target.
// Here the target is this machine, so the real tools answer.
func TestSSHFileAccess(t *testing.T) {
	for _, tool := range []string{"stat", "head", "find", "readlink"} {
		if _, err := lookCommand(tool); err != nil {
			t.Skipf("%s is not installed", tool)
		}
	}
	tr, _ := connectTest(t)
	root := writeTree(t, map[string]string{
		"etc/app.conf":            "Key value\n",
		"etc/it's a dir/f;id.txt": "odd name",
		"etc/link":                "-> app.conf",
		"etc/dirlink":             "-> it's a dir",
		"etc/dangling":            "-> /nonexistent/x",
		"etc/empty/":              "",
		"etc/big":                 strings.Repeat("x", 5000),
	})
	p := func(rel string) string { return filepath.Join(root, rel) }

	data, err := tr.ReadFile(bg, p("etc/app.conf"), 100)
	if err != nil || string(data) != "Key value\n" {
		t.Errorf("ReadFile: %q, %v", data, err)
	}
	data, err = tr.ReadFile(bg, p("etc/it's a dir/f;id.txt"), 100)
	if err != nil || string(data) != "odd name" {
		t.Errorf("ReadFile with quote, space and semicolon in the path: %q, %v", data, err)
	}
	data, err = tr.ReadFile(bg, p("etc/link"), 100)
	if err != nil || string(data) != "Key value\n" {
		t.Errorf("ReadFile through a link: %q, %v", data, err)
	}
	data, err = tr.ReadFile(bg, p("etc/big"), 4999)
	if !errors.Is(err, ErrTooLarge) || len(data) != 0 {
		t.Errorf("over the cap: %d bytes, %v", len(data), err)
	}
	if data, err = tr.ReadFile(bg, p("etc/big"), 5000); err != nil || len(data) != 5000 {
		t.Errorf("at the cap: %d bytes, %v", len(data), err)
	}
	if _, err = tr.ReadFile(bg, p("etc/nope"), 100); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing: %v", err)
	}
	if _, err = tr.ReadFile(bg, p("etc/dangling"), 100); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("dangling link: %v", err)
	}
	if _, err = tr.ReadFile(bg, p("etc/empty"), 100); !errors.Is(err, errNotRegular) {
		t.Errorf("directory: %v", err)
	}
	if _, err = tr.ReadFile(bg, p("etc/app.conf")+"\nid", 100); !errors.Is(err, errInvalidArgv) {
		t.Errorf("newline in a path: %v", err)
	}
	if _, err = tr.ReadFile(bg, "relative/path", 100); err == nil {
		t.Error("relative path accepted")
	}

	fi, err := tr.Stat(bg, p("etc/link"))
	if err != nil || fi.Size != 10 || fi.IsDir || fi.Mode != 0o644 {
		t.Errorf("Stat: %+v, %v", fi, err)
	}
	fi, err = tr.Stat(bg, p("etc/dirlink"))
	if err != nil || !fi.IsDir {
		t.Errorf("Stat of a directory link: %+v, %v", fi, err)
	}
	if _, err = tr.Stat(bg, p("etc/nope")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Stat missing: %v", err)
	}

	entries, err := tr.ReadDir(bg, p("etc"))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	kinds := map[string]DirEntry{}
	for _, e := range entries {
		names = append(names, e.Name)
		kinds[e.Name] = e
	}
	want := "app.conf big dangling dirlink empty it's a dir link"
	if strings.Join(names, " ") != want {
		t.Errorf("ReadDir names = %q, want %q", strings.Join(names, " "), want)
	}
	if !kinds["empty"].IsDir || !kinds["link"].IsSymlink || kinds["link"].IsDir || !kinds["dirlink"].IsSymlink || kinds["app.conf"].IsDir {
		t.Errorf("ReadDir kinds: %+v", kinds)
	}
	if entries, err = tr.ReadDir(bg, p("etc/empty")); err != nil || len(entries) != 0 {
		t.Errorf("empty directory: %v, %v", entries, err)
	}
	if entries, err = tr.ReadDir(bg, p("etc/dirlink")); err != nil || len(entries) != 1 || entries[0].Name != "f;id.txt" {
		t.Errorf("ReadDir through a link: %+v, %v", entries, err)
	}
	if _, err = tr.ReadDir(bg, p("etc/app.conf")); !errors.Is(err, syscall.ENOTDIR) {
		t.Errorf("ReadDir of a file: %v", err)
	}
	if _, err = tr.ReadDir(bg, p("nope")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("ReadDir missing: %v", err)
	}

	target, err := tr.ReadLink(bg, p("etc/link"))
	if err != nil || target != "app.conf" {
		t.Errorf("ReadLink: %q, %v", target, err)
	}
	if _, err = tr.ReadLink(bg, p("etc/app.conf")); err == nil {
		t.Error("ReadLink of a regular file succeeded")
	}
	resolved, err := tr.resolvePath(bg, p("etc/dirlink/f;id.txt"))
	wantResolved, _ := filepath.EvalSymlinks(p("etc/it's a dir/f;id.txt"))
	if err != nil || resolved != wantResolved {
		t.Errorf("resolvePath = %q, %v, want %q", resolved, err, wantResolved)
	}
}

// A file name with a newline cannot be told apart from two entries in the
// listing, so the listing is refused as a whole.
func TestSSHReadDirRefusesAmbiguousNames(t *testing.T) {
	if _, err := lookCommand("find"); err != nil {
		t.Skip("find is not installed")
	}
	tr, _ := connectTest(t)
	root := writeTree(t, map[string]string{"d/ok": "x"})
	if err := os.WriteFile(filepath.Join(root, "d", "bad\nname"), []byte("x"), 0o644); err != nil {
		t.Skipf("cannot create a file with a newline in its name: %v", err)
	}
	if entries, err := tr.ReadDir(bg, filepath.Join(root, "d")); err == nil {
		t.Errorf("listing with an ambiguous name was returned: %+v", entries)
	}
}

func TestRemoteToolErrors(t *testing.T) {
	cases := []struct {
		stderr string
		want   error
	}{
		{"stat: cannot statx '/x': No such file or directory\n", fs.ErrNotExist},
		{"stat: can't stat '/x': No such file or directory\n", fs.ErrNotExist},
		{"head: cannot open '/etc/shadow' for reading: Permission denied\n", fs.ErrPermission},
		{"stat: cannot statx '/etc/passwd/x': Not a directory\n", syscall.ENOTDIR},
		{"stat: cannot statx '/a': Too many levels of symbolic links\n", errSymlinkLoop},
	}
	for _, c := range cases {
		err := toolError("stat", "/x", &CommandResult{Stderr: []byte(c.stderr), ExitCode: 1})
		if !errors.Is(err, c.want) {
			t.Errorf("toolError(%q) = %v, want %v", c.stderr, err, c.want)
		}
	}
	err := toolError("stat", "/x", &CommandResult{Stderr: []byte("something \x1b[31modd\nsecond line"), ExitCode: 2})
	if err == nil || strings.ContainsAny(err.Error(), "\x1b\n") {
		t.Errorf("unprintable bytes in the error: %q", err)
	}
}
