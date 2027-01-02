package collect

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// device is a small Linux machine with an SSH server that lives in the memory of
// the test: a few files, and the four tools that read them. Together with
// testing/synctest it has a clock of its own, so ten minutes of a slow line cost
// nothing. Its connection has no socket, because invented time stands still while
// a goroutine waits for one.
//
// The library for SSH holds a lock while it writes. A line that sleeps inside
// Write stops the invented time for ever, so speed is made in deliver.
type device struct {
	files map[string]string // by absolute path
	links map[string]string
	// plain is an account that is not told which program a process runs.
	plain bool

	// cutAt ends the connection and stallAt the answers after so many bytes of
	// the device. rate is the speed of its line in bytes a second.
	cutAt, stallAt, rate int
	// takes is how long a command runs.
	takes func(argv []string) time.Duration
	// refuses is a command that the server does not start, rejects the number of a
	// channel that it does not open.
	refuses func(argv []string) bool
	rejects int
	// special answers a command in another way. It reports whether it did.
	special func(argv []string, ch ssh.Channel) bool
	// limits is true when the device has the command timeout, as nearly every real one
	// does. The question for it is in no list of commands, and costs no time.
	limits bool

	mu       sync.Mutex
	sent     int        // bytes of the device
	commands [][]string // in order
	gone     chan struct{}
}

var (
	deviceKeysOnce sync.Once
	deviceHost     ssh.Signer
	deviceUser     ed25519.PrivateKey
)

// open logs in to the device.
func (d *device) open(t *testing.T, change ...func(*OpenOptions)) *sshTransport {
	t.Helper()
	deviceKeysOnce.Do(func() {
		_, host, _ := ed25519.GenerateKey(rand.Reader)
		deviceHost, _ = ssh.NewSignerFromSigner(host)
		_, deviceUser, _ = ed25519.GenerateKey(rand.Reader)
	})
	d.gone = make(chan struct{})
	opts := OpenOptions{SSHSigner: deviceUser, SSHHostKey: func(context.Context, string, string, []byte) error { return nil },
		Dial: func(context.Context, string, string) (net.Conn, error) {
			up, down := newLane(), newLane()
			go d.serve(&memConn{in: down, out: up, device: d})
			return &memConn{in: up, out: down}, nil
		}}
	for _, f := range change {
		f(&opts)
	}
	tr, err := Open("ssh://scan@device.example.com", opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() }) // or a bubble never ends
	return tr.(*sshTransport)
}

func (d *device) bytes() int { d.mu.Lock(); defer d.mu.Unlock(); return d.sent }

func (d *device) asked() [][]string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.commands)
}

// sleep ends with the connection. The time of a bubble stops with its test, and
// whoever still sleeps then never wakes up.
func (d *device) sleep(t time.Duration) {
	select {
	case <-time.After(t):
	case <-d.gone:
	}
}

func (d *device) serve(conn net.Conn) {
	defer close(d.gone)
	defer conn.Close()
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) { return nil, nil }}
	cfg.AddHostKey(deviceHost)
	_, chans, reqs, err := ssh.NewServerConn(conn, cfg)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(reqs)
	n := 0
	for c := range chans {
		if n++; n == d.rejects {
			c.Reject(ssh.ResourceShortage, "not now")
			continue
		}
		ch, requests, err := c.Accept()
		if err != nil {
			return
		}
		go func() {
			defer ch.Close()
			for r := range requests {
				if r.Type != "exec" {
					r.Reply(false, nil)
					continue
				}
				argv := strings.Split(strings.Trim(string(r.Payload[4:]), "'"), "' '")
				argv = argv[1+len(commandEnv):]
				if argv[0] == "timeout" {
					r.Reply(true, nil)
					if !d.limits {
						exitStatus(ch, 127)
						return
					}
					seconds, _ := strconv.Atoi(argv[3])
					if argv = argv[4:]; argv[0] == "true" {
						exitStatus(ch, 0)
						return
					}
					defer time.AfterFunc(time.Duration(seconds)*time.Second, func() {
						exitStatus(ch, killedExit)
						ch.Close()
					}).Stop()
				}
				d.mu.Lock()
				d.commands = append(d.commands, argv)
				d.mu.Unlock()
				if d.refuses != nil && d.refuses(argv) {
					r.Reply(false, nil)
					continue
				}
				if !d.limits {
					r.Reply(true, nil)
				}
				if d.takes != nil {
					d.sleep(d.takes(argv))
				}
				if d.special != nil && d.special(argv, ch) {
					return
				}
				out, errs, code := d.tool(argv)
				io.WriteString(ch, out)
				io.WriteString(ch.Stderr(), errs)
				exitStatus(ch, code)
				return
			}
		}()
	}
}

func exitStatus(ch ssh.Channel, code int) {
	ch.SendRequest("exit-status", false, binary.BigEndian.AppendUint32(nil, uint32(code)))
}

// tool runs one of the commands that remoteFS uses.
func (d *device) tool(argv []string) (stdout, stderr string, code int) {
	var out, errs strings.Builder
	missing := func(p string) {
		word := map[string]string{"stat": "cannot statx", "head": "cannot open", "find": ""}[argv[0]]
		fmt.Fprintf(&errs, "%s: %s '%s': No such file or directory\n", argv[0], word, p)
		code = 1
	}
	// paths are the words behind the options.
	paths := func(n int) []string {
		if len(argv) > n && argv[n] == "--" {
			n++
		}
		return argv[n:]
	}
	switch argv[0] {
	case "stat":
		follow, i := argv[1] == "-L", 1
		if follow {
			i = 2
		}
		for _, p := range paths(i + 2) {
			real, ok := d.real(p, follow)
			if d.plain && follow && strings.HasPrefix(p, "/proc/") && strings.HasSuffix(p, "/exe") {
				fmt.Fprintf(&errs, "stat: cannot statx '%s': Permission denied\n", p)
				code = 1
				continue
			}
			if !ok {
				missing(p)
				continue
			}
			out.WriteString(d.describe(argv[i+1], p, real) + "\n")
		}
	case "readlink":
		if argv[1] == "-f" {
			for _, p := range paths(2) {
				real, ok := d.real(p, true)
				if _, parent := d.real(path.Dir(p), true); !ok && !parent {
					code = 1
					continue
				}
				out.WriteString(real + "\n")
			}
			break
		}
		for _, p := range paths(1) {
			if to, ok := d.links[p]; ok {
				out.WriteString(to + "\n")
			} else {
				code = 1
			}
		}
	case "head":
		names, i := argv[1] == "-v", 1
		if names {
			i = 2
		}
		n, _ := strconv.Atoi(argv[i+1])
		for _, p := range paths(i + 2) {
			real, _ := d.real(p, true)
			text, ok := d.files[real]
			if !ok {
				missing(p)
				continue
			}
			if names {
				if out.Len() > 0 {
					out.WriteString("\n")
				}
				out.WriteString("==> " + p + " <==\n")
			}
			out.WriteString(text[:min(n, len(text))])
		}
	case "find":
		format := argv[slices.Index(argv, "-c")+1]
		if argv[2] == "/proc" && slices.Contains(argv, "exe") {
			for p := range d.links {
				switch {
				case !strings.HasPrefix(p, "/proc/") || !strings.HasSuffix(p, "/exe"):
				case d.plain:
					out.WriteString(strings.NewReplacer("%n", p, "%N", "'"+p+"'").Replace(format) + "\n")
					code = 1
				default:
					out.WriteString(d.describe(format, p, p) + "\n")
				}
			}
			break
		}
		for _, dir := range argv[2:] {
			if strings.HasPrefix(dir, "-") {
				break
			}
			real, ok := d.real(dir, true)
			if !ok {
				missing(dir)
				continue
			}
			for _, name := range d.list(real) {
				out.WriteString(d.describe(format, path.Join(dir, name), path.Join(real, name)) + "\n")
			}
		}
	default:
		return "", "env: '" + argv[0] + "': No such file or directory\n", 127
	}
	return out.String(), errs.String(), code
}

// real follows the links of a path, and says whether something is there.
func (d *device) real(p string, last bool) (string, bool) {
	for n := 0; n < 20; n++ {
		parts, found := strings.Split(strings.Trim(p, "/"), "/"), false
		for i := range parts {
			at := "/" + strings.Join(parts[:i+1], "/")
			to, ok := d.links[at]
			if !ok || i == len(parts)-1 && !last {
				continue
			}
			if !strings.HasPrefix(to, "/") {
				to = path.Join(path.Dir(at), to)
			}
			p, found = path.Join(append([]string{to}, parts[i+1:]...)...), true
			break
		}
		if !found {
			break
		}
	}
	_, file := d.files[p]
	_, link := d.links[p]
	return p, file || link && !last || len(d.list(p)) > 0
}

// list returns the names in a directory.
func (d *device) list(dir string) []string {
	var out []string
	prefix := strings.TrimSuffix(dir, "/") + "/"
	for _, m := range []map[string]string{d.files, d.links} {
		for p := range m {
			if rest, ok := strings.CutPrefix(p, prefix); ok {
				if name, _, _ := strings.Cut(rest, "/"); !slices.Contains(out, name) {
					out = append(out, name)
				}
			}
		}
	}
	slices.Sort(out)
	return out
}

func (d *device) describe(format, shown, p string) string {
	size, mode, name := len(d.files[p]), "81a4", "'"+shown+"'"
	if to, ok := d.links[p]; ok {
		size, mode, name = len(to), "a1ff", name+" -> '"+to+"'"
	} else if _, ok := d.files[p]; !ok {
		size, mode = 4096, "41ed"
	}
	inode := 0
	for _, c := range p {
		inode = (inode*31 + int(c)) & 0xffffff
	}
	return strings.NewReplacer("%s", strconv.Itoa(size), "%f", mode, "%n", shown, "%N", name, "%d", "1", "%i", strconv.Itoa(inode), "%Y", "946000000", "%Z", "946000000").Replace(format)
}

// lane is one direction of a connection in memory.
type lane struct {
	mu       sync.Mutex
	cond     *sync.Cond
	ready    []byte   // can be read
	waiting  [][]byte // still on the way
	moving   bool
	closed   bool
	stalled  bool
	deadline time.Time
}

func newLane() *lane {
	l := &lane{}
	l.cond = sync.NewCond(&l.mu)
	return l
}

type memConn struct {
	in, out *lane
	device  *device // set on its side
}

func (c *memConn) Read(p []byte) (int, error) {
	l := c.in
	l.mu.Lock()
	defer l.mu.Unlock()
	for {
		switch {
		case len(l.ready) > 0:
			n := copy(p, l.ready)
			l.ready = l.ready[n:]
			return n, nil
		case l.closed:
			return 0, io.EOF
		case !l.deadline.IsZero() && !time.Now().Before(l.deadline):
			return 0, os.ErrDeadlineExceeded
		}
		l.cond.Wait()
	}
}

func (c *memConn) Write(p []byte) (int, error) {
	l := c.out
	if d := c.device; d != nil {
		d.mu.Lock()
		room := len(p)
		if d.cutAt > 0 {
			room = min(room, max(0, d.cutAt-d.sent))
		}
		d.sent += len(p)
		stall := d.stallAt > 0 && d.sent > d.stallAt
		d.mu.Unlock()
		if stall {
			l.mu.Lock()
			l.stalled = true
			l.mu.Unlock()
		}
		if room < len(p) { // what fits still arrives, as on a line that breaks
			l.put(p[:room], d)
			c.Close()
			return room, syscall.ECONNRESET
		}
	}
	return l.put(p, c.device)
}

// put sends bytes on their way. d is the device when it sends them.
func (l *lane) put(p []byte, d *device) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	switch {
	case l.closed:
		return 0, io.ErrClosedPipe
	case l.stalled:
	case d != nil && d.rate > 0:
		l.waiting = append(l.waiting, slices.Clone(p))
		if !l.moving {
			l.moving = true
			go l.deliver(d)
		}
	default:
		l.ready = append(l.ready, p...)
		l.cond.Broadcast()
	}
	return len(p), nil
}

// deliver hands on what waits, as fast as the line is.
func (l *lane) deliver(d *device) {
	for {
		l.mu.Lock()
		if len(l.waiting) == 0 || l.closed {
			l.moving = false
			l.mu.Unlock()
			return
		}
		p := l.waiting[0]
		l.waiting = l.waiting[1:]
		l.mu.Unlock()
		d.sleep(time.Duration(len(p)) * time.Second / time.Duration(d.rate))
		l.mu.Lock()
		l.ready = append(l.ready, p...)
		l.cond.Broadcast()
		l.mu.Unlock()
	}
}

func (c *memConn) Close() error {
	for _, l := range []*lane{c.in, c.out} {
		l.mu.Lock()
		l.closed = true
		l.cond.Broadcast()
		l.mu.Unlock()
	}
	return nil
}

func (c *memConn) LocalAddr() net.Addr              { return hostAddr("192.0.2.1:22") }
func (c *memConn) RemoteAddr() net.Addr             { return hostAddr("192.0.2.2:22") }
func (c *memConn) SetWriteDeadline(time.Time) error { return nil }
func (c *memConn) SetDeadline(t time.Time) error    { return c.SetReadDeadline(t) }
func (c *memConn) SetReadDeadline(t time.Time) error {
	l := c.in
	l.mu.Lock()
	defer l.mu.Unlock()
	l.deadline = t
	if !t.IsZero() {
		time.AfterFunc(time.Until(t), func() { l.mu.Lock(); defer l.mu.Unlock(); l.cond.Broadcast() })
	}
	return nil
}

// debianDevice is a Debian 12 with sshd, some packages and some processes.
func debianDevice(packages, processes int) *device {
	d := &device{links: map[string]string{"/bin": "usr/bin", "/sbin": "usr/sbin", "/lib": "usr/lib"}, files: map[string]string{
		"/etc/os-release":                     "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nNAME=\"Debian GNU/Linux\"\nVERSION_ID=\"12\"\nVERSION_CODENAME=bookworm\nID=debian\n",
		"/etc/ssh/sshd_config":                "Include /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication no\n",
		"/etc/ssh/sshd_config.d/10.conf":      "UsePAM yes\n",
		"/usr/sbin/sshd":                      "\x7fELF",
		"/usr/sbin/nginx":                     "\x7fELF",
		"/usr/bin/sleep":                      "\x7fELF",
		"/etc/nginx/nginx.conf":               "user www-data;\nevents { }\nhttp { resolver 192.0.2.53; server { listen 80; } }\n",
		"/usr/lib/systemd/system/a.unit":      "",
		"/usr/lib/systemd/system/ssh.service": "[Service]\nExecStart=/usr/sbin/sshd -D $SSHD_OPTS\n[Install]\nWantedBy=multi-user.target\n",
		"/proc/stat":                          "cpu  1 1 1 1\nbtime 946000000\n",
		"/proc/sys/kernel/osrelease":          "6.1.0-18-amd64\n",
	}}
	var status strings.Builder
	add := func(name, version string) {
		fmt.Fprintf(&status, "Package: %s\nStatus: install ok installed\nArchitecture: amd64\nVersion: %s\nDescription: text\n%s\n", name, version, strings.Repeat(" a line about this package that nobody reads here\n", 8))
	}
	add("openssh-server", "1:9.2p1-2+deb12u2")
	add("nginx", "1.22.1-9")
	add("libc6", "2.36-9")
	for i := range packages - 3 {
		add(fmt.Sprintf("package-%04d", i), "1.0-1")
	}
	d.files["/var/lib/dpkg/status"] = status.String()
	d.process(1, "systemd", "/usr/lib/systemd/systemd", "/sbin/init", "0::/init.scope")
	d.files["/usr/lib/systemd/systemd"] = "\x7fELF"
	d.process(2, "kthreadd", "", "", "0::/")
	for name, text := range map[string]string{"cgroup": "0::/user.slice/user-0.slice/session-1.scope\n", "status": "Name:\thead\nNSpid:\t999\n", "mountinfo": "21 1 8:1 / / rw - ext4 /dev/sda1 rw\n"} {
		d.files["/proc/self/"+name] = text
	}
	for i := range processes - 2 {
		switch i {
		case 0:
			d.process(100, "sshd", "/usr/sbin/sshd", "/usr/sbin/sshd\x00-D", "0::/system.slice/ssh.service")
		default:
			d.process(100+i, "sleep", "/usr/bin/sleep", "sleep\x00900", "0::/user.slice/user-0.slice/session-1.scope")
		}
	}
	return d
}

func (d *device) process(pid int, name, exe, cmdline, groups string) {
	dir, flags := "/proc/"+strconv.Itoa(pid)+"/", 4194560
	if exe == "" {
		flags = kernelThread
	} else {
		d.links[dir+"exe"] = exe
		cmdline += "\x00"
	}
	d.files[dir+"stat"] = fmt.Sprintf("%d (%s) S 1 1 1 0 -1 %d 1 1 1 1 1 1 1 1 20 0 1 0 500 1 1 1\n", pid, name, flags)
	d.files[dir+"cmdline"] = cmdline
	d.files[dir+"comm"] = name + "\n"
	d.files[dir+"status"] = fmt.Sprintf("Name:\t%s\nPid:\t%d\nPPid:\t1\nUid:\t0\t0\t0\t0\nNSpid:\t%d\n", name, pid, pid)
	d.files[dir+"cgroup"] = groups + "\n"
	d.files[dir+"mountinfo"] = "21 1 8:1 / / rw - ext4 /dev/sda1 rw\n"
}
