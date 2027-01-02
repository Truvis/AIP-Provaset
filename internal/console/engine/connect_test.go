package engine

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os/exec"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"provaset/internal/collect"
	"provaset/internal/console/core"
	"provaset/internal/model"
)

// These tests use the real scanner, the real services for keys and host keys,
// and SSH servers of their own on the loopback address.

// restOfTheConsole is what rest was before the tests switched it off.
var restOfTheConsole = rest

func init() { rest = -1 }

func TestTheConsoleLetsMachinesRest(t *testing.T) {
	if restOfTheConsole != 0 {
		t.Errorf("rest is %s: the console no longer takes the rest of the scanner", restOfTheConsole)
	}
}

// sshServer is a server on 127.0.0.1 that runs what it is asked with /bin/sh.
type sshServer struct {
	addr string
	mu   sync.Mutex
	// hostKeys and authorized can change while it runs.
	hostKeys   []ssh.Signer
	authorized ssh.PublicKey
	silent     bool // commands get no answer
	strange    bool // no command that is asked for exists
	// files replaces the real files and commands: the machine has these files
	// and nothing else.
	files map[string]string
	// says is what a command of files writes to its standard error besides the usual
	// words.
	says string
	// endsAfter cuts the connection instead of an answer when so many commands
	// were asked for in it, 0 never.
	endsAfter int
	// version is the first line, "" for that of the library.
	version  string
	users    []string
	conns    atomic.Int32
	commands atomic.Int32
}

func (s *sshServer) change(f func()) { s.mu.Lock(); defer s.mu.Unlock(); f() }

func (s *sshServer) tried() int { s.mu.Lock(); defer s.mu.Unlock(); return len(s.users) }

func serveSSH(t *testing.T, hostKeys ...ssh.Signer) *sshServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	no(t, err)
	t.Cleanup(func() { ln.Close() })
	s := &sshServer{addr: ln.Addr().String(), hostKeys: hostKeys}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			s.conns.Add(1)
			go s.serve(conn)
		}
	}()
	return s
}

func (s *sshServer) serve(conn net.Conn) {
	defer conn.Close()
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.users = append(s.users, c.User())
		if s.authorized != nil && bytes.Equal(key.Marshal(), s.authorized.Marshal()) {
			return nil, nil
		}
		return nil, errors.New("this key is not authorized")
	}}
	s.mu.Lock()
	for _, k := range s.hostKeys {
		cfg.AddHostKey(k)
	}
	silent, strange, files, endsAfter, says := s.silent, s.strange, s.files, s.endsAfter, s.says
	cfg.ServerVersion = s.version
	s.mu.Unlock()
	_, chans, reqs, err := ssh.NewServerConn(conn, cfg)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(reqs)
	asked := 0
	for c := range chans {
		ch, requests, err := c.Accept()
		if err != nil {
			return
		}
		go func() {
			defer ch.Close()
			for r := range requests {
				if r.Type != "exec" || silent {
					if r.WantReply && !silent {
						r.Reply(false, nil)
					}
					continue
				}
				var p struct{ Command string }
				ssh.Unmarshal(r.Payload, &p)
				s.commands.Add(1)
				r.Reply(true, nil)
				if asked++; asked == endsAfter {
					conn.Close()
					return
				}
				if files != nil {
					out, code := inFiles(files, p.Command)
					io.WriteString(ch, out)
					if code != 0 {
						io.WriteString(ch.Stderr(), "stat: cannot statx 'x': No such file or directory\n"+says)
					}
					ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{code}))
					return
				}
				if strange {
					fmt.Fprintln(ch.Stderr(), "% Unknown command")
					ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{127}))
					return
				}
				cmd := exec.Command("/bin/sh", "-c", p.Command)
				cmd.Stdout, cmd.Stderr = ch, ch.Stderr()
				err := cmd.Run()
				var code uint32
				if e := (*exec.ExitError)(nil); errors.As(err, &e) {
					code = uint32(e.ExitCode())
				}
				ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{code}))
				return
			}
		}()
	}
}

// inFiles does what the scanner needs to read a file: readlink, stat and head.
func inFiles(files map[string]string, command string) (string, uint32) {
	argv := strings.Split(strings.Trim(command, "'"), "' '")
	text, ok := files[argv[len(argv)-1]]
	switch {
	case !ok:
		return "", 1
	case slices.Contains(argv, "readlink"):
		return argv[len(argv)-1] + "\n", 0
	case slices.Contains(argv, "stat") && slices.Contains(argv, "%s %f"):
		return fmt.Sprintf("%d 81a4\n", len(text)), 0
	case slices.Contains(argv, "head") && !slices.Contains(argv, "-v"):
		return text, 0
	}
	return "", 1
}

func hostKey(t *testing.T) ssh.Signer {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	no(t, err)
	s, err := ssh.NewSignerFromKey(key)
	no(t, err)
	return s
}

func rsaKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	no(t, err)
	return key
}

// openVault keeps secrets as they are and counts how often one is opened.
type openVault struct {
	core.UnimplementedVault
	opened atomic.Int32
	broken atomic.Bool
}

func (v *openVault) Seal(_ context.Context, _ core.SecretRef, p []byte) (core.Sealed, error) {
	return append(core.Sealed("sealed:"), p...), nil
}

func (v *openVault) Open(_ context.Context, _ core.SecretRef, s core.Sealed) ([]byte, error) {
	v.opened.Add(1)
	if v.broken.Load() {
		return []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nSECRETBYTES\n-----END OPENSSH PRIVATE KEY-----\n"), nil
	}
	return bytes.Clone(bytes.TrimPrefix(s, []byte("sealed:"))), nil
}

// realBench has the real scanner with real content and a console that may
// connect to the loopback address.
type realBench struct {
	*bench
	vault       *openVault
	credentials *core.CredentialService
	hostKeys    *core.HostKeyService
	key         core.Credential
	admin       core.Principal
}

func newRealBench(t *testing.T, allowed ...string) *realBench {
	t.Helper()
	r := &realBench{vault: &openVault{}, admin: person("ada", core.RoleAdmin)}
	if len(allowed) == 0 {
		allowed = []string{"127.0.0.0/8"}
	}
	policy := core.NetworkPolicy{}
	for _, a := range allowed {
		policy.Allowed = append(policy.Allowed, netip.MustParsePrefix(a))
	}
	src := newSource(t)
	src.publish(1, sample...)
	r.bench = newBench(t, func(b *bench, o *Options) {
		b.content = src.content(b)
		no(t, b.content.pullOnce(bg, core.System("content")))
		r.credentials = core.NewCredentialService(b.store, r.vault, b.time)
		r.hostKeys = core.NewHostKeyService(b.store, b.notices, b.time)
		o.Content, o.Credentials, o.HostKeys, o.Dialer = b.content, r.credentials, r.hostKeys, core.NewDialer(policy)
		o.run, o.facts, o.connect, o.MachineTimeout = nil, nil, 20*time.Second, time.Minute
	})
	r.hostKeys.SetEngine(r.engine)
	r.admin.ProofAt = r.time()
	key, err := r.credentials.Generate(bg, r.admin, "fleet")
	no(t, err)
	r.key = key
	r.start()
	return r
}

func publicKey(t *testing.T, c core.Credential) ssh.PublicKey {
	t.Helper()
	k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(c.PublicKey))
	no(t, err)
	return k
}

// ssh adds a machine that is reached over SSH at an address.
func (r *realBench) ssh(name, addr string, c core.Credential) core.Machine {
	r.t.Helper()
	m := core.Machine{ID: core.NewID(), Name: name, Kind: core.AccessSSH, Target: "ssh://provaset@" + addr, CredentialID: c.ID, Tags: []string{}, Enabled: true, HostKey: core.HostKeyNone,
		Importance: core.ImportanceNormal, Internet: core.ReachUnknown, CreatedBy: operator.Actor(), CreatedAt: r.time()}
	r.update(func(tx core.Tx) error { return tx.InsertMachine(bg, m) })
	return m
}

// approve fetches the host key and trusts it.
func (r *realBench) approve(m core.Machine) {
	r.t.Helper()
	k, err := r.hostKeys.Fetch(bg, operator, m.ID)
	no(r.t, err)
	_, err = r.hostKeys.ApproveFirst(bg, operator, core.FirstApproval{Keys: []core.SeenKey{{ID: k.ID, Fingerprint: k.Fingerprint}}, ByHand: true})
	no(r.t, err)
}

// one scans a machine and returns what became of it.
func (r *realBench) one(m core.Machine) core.ScanTarget {
	r.t.Helper()
	return r.targets(r.scan(m).ID)[0]
}

// TestSSH follows one machine: its key is not approved, then it is, the
// machine does not know our key, then it does, and at last it shows another
// host key. The private key is opened only when somebody can log in with it.
func TestSSH(t *testing.T) {
	r := newRealBench(t)
	first := hostKey(t)
	srv := serveSSH(t, first)
	m := r.ssh("web-01", srv.addr, r.key)

	x := r.one(m)
	if x.State != core.TargetFailed || x.ErrorKind != core.ErrorHostKey || x.Error != core.ErrHostKeyNotApproved.Message {
		t.Errorf("before the approval: %+v", x)
	}
	if n := srv.tried(); n != 0 || r.vault.opened.Load() != 0 {
		t.Errorf("before the approval, %d logins were tried and the key was opened %d times", n, r.vault.opened.Load())
	}
	if r.read(m).HostKey != core.HostKeyWaiting {
		t.Errorf("the key does not wait: %s", r.read(m).HostKey)
	}
	r.approve(m)
	if n := srv.tried(); n != 0 {
		t.Error("fetching the host key tries to log in")
	}

	x = r.one(m)
	if x.ErrorKind != core.ErrorLogin || !strings.Contains(x.Error, "unable to authenticate") {
		t.Errorf("a key that the machine does not know: %+v", x)
	}
	srv.change(func() { srv.authorized = publicKey(t, r.key) })
	opened := r.vault.opened.Load()
	x = r.one(m)
	if x.State != core.TargetCompleted || x.Evaluated != 3 || x.Access == core.AccessNone {
		t.Fatalf("a good scan: %+v", x)
	}
	if n := r.vault.opened.Load() - opened; n != 1 {
		t.Errorf("the key was opened %d times for one login", n)
	}
	if srv.users[0] != "provaset" {
		t.Errorf("the account is %q", srv.users[0])
	}
	if r.read(m).OS == "" {
		t.Error("the scan does not know the system")
	}
	res, err := r.engine.CheckAccess(bg, r.read(m))
	if err != nil || res.Error != "" || res.FactsSummary == nil || res.ContentVersion != 1 || res.CheckedAt.IsZero() {
		t.Errorf("an access check: %+v, %v", res, err)
	}
	r.notices.take()

	// The machine was installed again. Its key has another type now, and an
	// engine that only asked for the old type would see no key at all.
	other, err := ssh.NewSignerFromKey(rsaKey(t))
	no(t, err)
	srv.change(func() { srv.hostKeys, srv.users = []ssh.Signer{other}, nil })
	opened = r.vault.opened.Load()
	x = r.one(m)
	if x.ErrorKind != core.ErrorHostKey || !strings.Contains(x.Error, "another host key than the approved one") || srv.tried() != 0 || r.vault.opened.Load() != opened {
		t.Errorf("another host key: %+v, %d logins", x, srv.tried())
	}
	if r.read(m).HostKey != core.HostKeyChanged {
		t.Errorf("the machine says %s", r.read(m).HostKey)
	}
	notices := strings.Join(r.notices.take(), "\n")
	if !strings.Contains(notices, "host_key.changed") || strings.Contains(notices, "machine.unreachable") || strings.Contains(notices, "login") {
		t.Errorf("notices:\n%s", notices)
	}
	// A server with both keys shows the approved one.
	srv.change(func() { srv.hostKeys = []ssh.Signer{other, first} })
	if x = r.one(m); x.State != core.TargetCompleted {
		t.Errorf("a server with both keys: %+v", x)
	}
	// The same when the approved one is of a type that comes late in the order.
	late := serveSSH(t, other)
	late.change(func() { late.authorized = publicKey(t, r.key) })
	m = r.ssh("web-02", late.addr, r.key)
	r.approve(m)
	late.change(func() { late.hostKeys = []ssh.Signer{first, other} })
	if x = r.one(m); x.State != core.TargetCompleted {
		t.Errorf("a server that got another key next to the approved one: %+v", x)
	}
}

// TestNoWayIn: each cause has its own name, because each needs another repair.
func TestNoWayIn(t *testing.T) {
	r := newRealBench(t)
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	no(t, err)
	closed.Close()
	speaks := func(text string) string {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		no(t, err)
		t.Cleanup(func() { ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				if text == "" {
					t.Cleanup(func() { c.Close() })
					continue // says nothing and stays open
				}
				c.Write([]byte(text))
				c.Close()
			}
		}()
		return ln.Addr().String()
	}
	silent := serveSSH(t, hostKey(t))
	silent.change(func() { silent.silent, silent.authorized = true, publicKey(t, r.key) })

	insert := func(name, target string, kind core.AccessKind) core.Machine {
		m := core.Machine{ID: core.NewID(), Name: name, Kind: kind, Target: target, CredentialID: r.key.ID, Tags: []string{}, Enabled: true, HostKey: core.HostKeyNone,
			Importance: core.ImportanceNormal, Internet: core.ReachUnknown, CreatedBy: operator.Actor(), CreatedAt: r.time()}
		r.update(func(tx core.Tx) error { return tx.InsertMachine(bg, m) })
		return m
	}
	r.engine.opts.MachineTimeout, r.engine.opts.connect = 1500*time.Millisecond, 2*time.Second
	for name, tt := range map[string]struct {
		m    core.Machine
		kind core.ErrorKind
		word string
	}{
		"nothing listens":           {r.ssh("a", closed.Addr().String(), r.key), core.ErrorUnreachable, "refused"},
		"no SSH server":             {r.ssh("b", speaks("HTTP/1.1 400 Bad Request\r\n\r\n"), r.key), core.ErrorUnreachable, "handshake"},
		"a server that is mute":     {r.ssh("c", speaks(""), r.key), core.ErrorUnreachable, ""},
		"an address of its own":     {r.ssh("d", "169.254.169.254:22", r.key), core.ErrorUnreachable, "169.254.169.254"},
		"an address outside":        {r.ssh("e", "192.0.2.1:22", r.key), core.ErrorUnreachable, "This console may not connect to 192.0.2.1: it is outside of network.allowed_networks"},
		"no key":                    {r.ssh("f", "127.0.0.1:2", core.Credential{}), core.ErrorLogin, "No SSH key was chosen"},
		"the console itself":        {insert("g", "local:", core.AccessRootfs), core.ErrorOther, "does not open targets of this kind"},
		"a container":               {insert("h", "docker:web", core.AccessSSH), core.ErrorOther, "does not open targets of this kind"},
		"another kind than it says": {insert("l", "ssh://provaset@127.0.0.1:3", core.AccessWeb), core.ErrorOther, "does not open targets of this kind"},
		"a path nobody configured":  {insert("i", "rootfs:/etc", core.AccessRootfs), core.ErrorOther, "not in the configuration"},
	} {
		if x := r.one(tt.m); x.State != core.TargetFailed || x.ErrorKind != tt.kind || !strings.Contains(x.Error, tt.word) || strings.Contains(x.Error, "forbidden:") {
			t.Errorf("%s: %s, %q", name, x.ErrorKind, x.Error)
		}
	}
	m := r.ssh("silent", silent.addr, r.key)
	r.approve(m)
	begin := time.Now()
	if x := r.one(m); x.State != core.TargetFailed || x.ErrorKind != core.ErrorTimeout && x.ErrorKind != core.ErrorNoFacts || time.Since(begin) > 10*time.Second {
		t.Errorf("a machine that answers no command: %s after %s, %q", x.ErrorKind, time.Since(begin), x.Error)
	}
	if res, err := r.engine.CheckAccess(bg, r.ssh("nokey", "127.0.0.1:4", core.Credential{})); err != nil || res.ErrorKind != core.ErrorLogin || res.Error == "" || res.CheckedAt.IsZero() {
		t.Errorf("an access check without a key: %+v, %v", res, err)
	}
	router := serveSSH(t, hostKey(t))
	router.change(func() { router.strange, router.authorized = true, publicKey(t, r.key) })
	m = r.ssh("router", router.addr, r.key)
	r.approve(m)
	if x := r.one(m); x.State != core.TargetFailed || x.ErrorKind != core.ErrorPlatform {
		t.Errorf("a system without the usual commands: %s, %q", x.ErrorKind, x.Error)
	}
	for _, m := range []core.Machine{insert("j", "rootfs:/etc2", core.AccessRootfs), insert("k", "docker:web2", core.AccessSSH)} {
		if _, err := r.engine.FetchHostKey(bg, m); err == nil || !strings.Contains(err.Error(), "This ") {
			t.Errorf("the host key of %s: %v", m.Target, err)
		}
		if _, err := r.engine.CollectFacts(bg, m, r.content.active.Load().set.Detections[0]); err == nil {
			t.Errorf("facts of %s were read", m.Target)
		}
		if _, err := r.engine.CheckAccess(bg, m); err == nil {
			t.Errorf("the access to %s was checked", m.Target)
		}
	}
}

// TestASwitchGetsNoLogin: an address with a switch behind it was added as a Linux
// machine, and its host key was approved. The switch learns no account, sees no
// key and gets no command. The page says what answers there.
func TestASwitchGetsNoLogin(t *testing.T) {
	r := newRealBench(t)
	srv := serveSSH(t, hostKey(t))
	srv.change(func() { srv.version, srv.authorized = "SSH-2.0-Cisco-1.25", publicKey(t, r.key) })
	m := r.ssh("core-switch", srv.addr, r.key)
	r.approve(m)
	const says = `The server says "SSH-2.0-Cisco-1.25", which is the greeting of a Cisco device. A target with ssh:// is a Unix system, so nothing was asked and no key was offered.`
	if x := r.one(m); x.State != core.TargetFailed || x.ErrorKind != core.ErrorPlatform || x.Error != says {
		t.Errorf("a scan: %s, %s, %q", x.State, x.ErrorKind, x.Error)
	}
	if got := core.TroubleOf(r.read(m)); got != core.TroublePlatform {
		t.Errorf("the pages put it under %q", got)
	}
	if res, err := r.engine.CheckAccess(bg, m); err != nil || res.ErrorKind != core.ErrorPlatform || res.Error != says {
		t.Errorf("an access check: %s, %q, %v", res.ErrorKind, res.Error, err)
	}
	if _, err := r.engine.CollectFacts(bg, m, r.content.active.Load().set.Detections[0]); err == nil || !strings.Contains(err.Error(), "a Cisco device") || strings.Contains(err.Error(), core.ErrorKindLabel(core.ErrorUnreachable)) {
		t.Errorf("facts: %v", err)
	}
	if n := srv.tried(); n != 0 || srv.commands.Load() != 0 || r.vault.opened.Load() != 0 {
		t.Errorf("%d logins, %d commands, and the key was opened %d times", n, srv.commands.Load(), r.vault.opened.Load())
	}
}

// TestConnectionThatBreaks: a machine with an exposed flaw is cut off in the middle
// of a scan, wherever that is. The scan has failed. Nothing is closed, and the last
// good scan stays the one before.
func TestConnectionThatBreaks(t *testing.T) {
	r := newRealBench(t)
	srv := serveSSH(t, hostKey(t))
	srv.change(func() {
		srv.authorized = publicKey(t, r.key)
		srv.files = map[string]string{
			"/etc/os-release":      "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nID=debian\nVERSION_ID=\"12\"\n",
			"/var/lib/dpkg/status": "Package: libc6\nStatus: install ok installed\nArchitecture: amd64\nSource: glibc\nVersion: 2.36-9\n\n",
		}
	})
	m := r.ssh("db-01", srv.addr, r.key)
	r.approve(m)
	if x := r.one(m); x.State != core.TargetCompleted || x.Counts.Exposed != 1 {
		t.Fatalf("the first scan: %+v", x)
	}
	const id = "CVE-2023-4911"
	before, was := r.read(m), r.findings(m)[id]
	if was.Verdict != model.VerdictExposed || was.State != core.FindingOpen {
		t.Fatalf("the finding: %+v", was)
	}
	// The package was updated since, so a scan that is read to its end closes the
	// finding, and only such a scan.
	srv.change(func() {
		srv.files = maps.Clone(srv.files)
		srv.files["/var/lib/dpkg/status"] = strings.ReplaceAll(srv.files["/var/lib/dpkg/status"], "2.36-9", "2.36-9+deb12u3")
	})
	// Less is asked about a machine without a flaw, so the commands of such a scan are counted.
	twin := serveSSH(t, hostKey(t))
	twin.change(func() { twin.authorized, twin.files = publicKey(t, r.key), srv.files })
	other := r.ssh("db-02", twin.addr, r.key)
	r.approve(other)
	if x := r.one(other); x.State != core.TargetCompleted || x.Counts.Exposed != 0 {
		t.Fatalf("the scan that is counted: %+v", x)
	}
	all := int(twin.commands.Load())
	if all < 4 {
		t.Fatalf("a scan has %d commands", all)
	}
	for n := 1; n <= all; n++ {
		r.wait(time.Hour)
		srv.change(func() { srv.endsAfter = n })
		x := r.one(m)
		if x.State != core.TargetFailed || x.ErrorKind != core.ErrorUnreachable || x.Error != "The connection was lost while the machine was being read. Nothing of this scan counts, and all findings stay as they were." {
			t.Errorf("cut at command %d of %d: %s, %s, %q", n, all, x.State, x.ErrorKind, x.Error)
		}
		now, is := r.read(m), r.findings(m)[id]
		if !now.LastGoodScanAt.Equal(before.LastGoodScanAt) || !now.LastScanAt.After(before.LastScanAt) {
			t.Errorf("cut at command %d: last good scan %s, before it was %s", n, now.LastGoodScanAt, before.LastGoodScanAt)
		}
		if is.UncheckedSince.IsZero() {
			t.Errorf("cut at command %d: the page of the finding does not say that nobody has looked since", n)
		}
		if is.UncheckedSince = was.UncheckedSince; !reflect.DeepEqual(is, was) {
			t.Errorf("cut at command %d: the finding has changed: %s, %s, installed %s", n, is.State, is.Verdict, is.InstalledVersion)
		}
		if got := core.TroubleOf(now); got != core.TroubleNoAnswer {
			t.Errorf("cut at command %d: the pages put it under %q", n, got)
		}
	}
	srv.change(func() { srv.endsAfter = 0 })
	if x := r.one(m); x.State != core.TargetCompleted || r.findings(m)[id].State == core.FindingOpen {
		t.Errorf("a whole scan: %s, the finding is %s", x.State, r.findings(m)[id].State)
	}
	srv.change(func() { srv.endsAfter = 1 })
	if res, err := r.engine.CheckAccess(bg, m); err != nil || res.ErrorKind != core.ErrorUnreachable || !strings.HasPrefix(res.Error, "The connection was lost") {
		t.Errorf("an access check: %s, %q, %v", res.ErrorKind, res.Error, err)
	}
}

// TestLostHasItsOwnWords: the scanner hands errors on as text.
func TestLostHasItsOwnWords(t *testing.T) {
	c := &connection{kind: core.AccessSSH, dialed: true, verified: true, entered: true}
	for text, want := range map[string]struct {
		kind core.ErrorKind
		says string
	}{
		"collecting facts: " + collect.ErrConnectionLost.Error() + ": it ended": {core.ErrorUnreachable, "The connection was lost while the machine was being read. Nothing"},
		"collecting facts: " + collect.ErrNoLongerAnswers.Error():               {core.ErrorTimeout, "The connection was lost while the machine was being read: it no longer answered. Nothing"},
		"not finished within 15m0s: " + collect.ErrConnectionLost.Error():       {core.ErrorTimeout, "not finished within 15m0s"},
	} {
		if got := c.errorKind(text); got != want.kind {
			t.Errorf("%s: %s, want %s", text, got, want.kind)
		}
		if got := c.words(text); !strings.HasPrefix(got, want.says) || strings.Contains(got, "refused") {
			t.Errorf("%s: %q", text, got)
		}
	}
}

// TestStoredKeys: every kind of key that can be stored logs in, also one with
// a passphrase, and one that is damaged says so without a part of it.
func TestStoredKeys(t *testing.T) {
	r := newRealBench(t)
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	no(t, err)
	locked, err := ssh.MarshalPrivateKeyWithPassphrase(ed, "c", []byte("open sesame"))
	no(t, err)
	big, err := ssh.MarshalPrivateKey(rsaKey(t), "c")
	no(t, err)
	server := func(name string, c core.Credential) core.Machine {
		srv := serveSSH(t, hostKey(t))
		srv.change(func() { srv.authorized = publicKey(t, c) })
		m := r.ssh(name, srv.addr, c)
		r.approve(m)
		return m
	}
	for name, in := range map[string]core.ImportedKey{
		"passphrase": {Name: "locked", PrivateKey: pem.EncodeToMemory(locked), Passphrase: []byte("open sesame")},
		"rsa":        {Name: "rsa", PrivateKey: pem.EncodeToMemory(big)},
	} {
		c, err := r.credentials.Import(bg, r.admin, in)
		no(t, err)
		if x := r.one(server(name, c)); x.State != core.TargetCompleted {
			t.Errorf("%s: %s, %q", name, x.ErrorKind, x.Error)
		}
	}
	m := server("damaged", r.key)
	r.vault.broken.Store(true)
	if x := r.one(m); x.State != core.TargetFailed || x.ErrorKind != core.ErrorOther || strings.Contains(x.Error, "SECRETBYTES") || !strings.HasPrefix(x.Error, "The stored SSH key could not be used: ") || !strings.Contains(x.Error, "cannot be read") {
		t.Errorf("a damaged key: %s, %q", x.ErrorKind, x.Error)
	}
}

// TestWeb: a web address is asked through the same rules for addresses, and
// what its banner says makes a finding.
func TestWeb(t *testing.T) {
	r := newRealBench(t)
	version := "nginx/1.20.0"
	var hits atomic.Int32
	elsewhere := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer elsewhere.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Server", version)
	}))
	defer srv.Close()
	web := func(name, url string) core.Machine {
		m := core.Machine{ID: core.NewID(), Name: name, Kind: core.AccessWeb, Target: url, Tags: []string{}, Enabled: true, HostKey: core.HostKeyNone,
			Importance: core.ImportanceNormal, Internet: core.ReachYes, CreatedBy: operator.Actor(), CreatedAt: r.time()}
		r.update(func(tx core.Tx) error { return tx.InsertMachine(bg, m) })
		return m
	}
	m := web("shop", srv.URL)
	if x := r.one(m); x.State != core.TargetCompleted || x.Counts.Potential != 1 || x.WithoutProbe != 2 {
		t.Errorf("%+v", x)
	}
	if f := r.findings(m)["CVE-2021-23017"]; f.Verdict != model.VerdictPotential || f.Status != core.FindingOpen {
		t.Errorf("%+v", f)
	}
	// The page of the machine says what was read, after a scan too.
	read := func(what string, want core.AccessSource) {
		t.Helper()
		x := ask(r.bench, func(rd core.Reader) (core.AccessResult, error) { return rd.AccessResult(bg, m.ID) })
		if len(x.Sources) != 1 || !reflect.DeepEqual(x.Sources[0], want) || !x.CheckedAt.Equal(r.time()) || x.ContentVersion != 1 {
			t.Errorf("%s: %+v", what, x)
		}
	}
	read("a version in the banner", core.AccessSource{Fact: "http", Read: true, N: 1, Value: "nginx/1.20.0", Detections: []string{"CVE-2021-23017"}})
	version = "nginx"
	r.wait(time.Hour)
	r.one(m)
	read("a server that hides its version", core.AccessSource{Fact: "http", Reason: "the server shows no version"})
	if f := r.findings(m)["CVE-2021-23017"]; f.Status != core.FindingOpen || !f.NotChecked {
		t.Errorf("a server that hides its version closes the finding: %+v", f)
	}
	version = "nginx/1.27.0"
	r.wait(time.Hour)
	r.one(m)
	if f := r.findings(m)["CVE-2021-23017"]; f.Status != core.FindingResolved || f.Resolution != core.ResolvedBanner {
		t.Errorf("a new version: %+v", f)
	}
	res, err := r.engine.CheckAccess(bg, m)
	if err != nil || res.Error != "" || len(res.Sources) != 1 || res.Sources[0].Value != "nginx/1.27.0" {
		t.Errorf("an access check: %+v, %v", res, err)
	}
	srv.Close()
	if x := r.one(m); x.ErrorKind != core.ErrorUnreachable {
		t.Errorf("a server that is gone: %s, %q", x.ErrorKind, x.Error)
	}
	if x := r.one(web("meta", "http://169.254.169.254")); x.ErrorKind != core.ErrorUnreachable || !strings.Contains(x.Error, "169.254.169.254") {
		t.Errorf("a metadata service: %s, %q", x.ErrorKind, x.Error)
	}
	if hits.Load() != 0 {
		t.Error("a server that nobody named was asked")
	}
}

// TestSharedContent: many machines at the same time read one set. It is here
// for the race detector.
func TestSharedContent(t *testing.T) {
	r := newRealBench(t)
	srv := serveSSH(t, hostKey(t))
	srv.change(func() { srv.authorized = publicKey(t, r.key) })
	_, port, _ := net.SplitHostPort(srv.addr)
	ms := []core.Machine{r.ssh("a", "localhost:"+port, r.key), r.ssh("b", srv.addr, r.key)}
	for _, m := range ms {
		r.approve(m)
	}
	if s := r.scan(ms...); s.State != core.ScanCompleted {
		t.Errorf("%+v", s)
	}
}
