package collect

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"provaset/internal/model"
)

// Windows over OpenSSH (docs/PLATFORMS.md stage 9). A target
// "ssh+windows://provaset@host" is no machine on which commands can run. The
// account there may start one program, whatever it is asked, and that program
// prints one document. So this is no Transport: there is one session, one word is
// sent, and what comes back is handed on. What it means is for package document.
//
// The host key, the key for the login and the one attempt are those of a target
// with ssh://.

// ErrNotWindows marks a server whose greeting is not that of the SSH server of
// Windows. Nothing was sent to it.
var ErrNotWindows = errors.New("no Windows answers")

// targetWindows is how such a target begins.
const targetWindows = "ssh+windows://"

// Limits of the one answer. PowerShell can need half a minute for its first start
// on a machine that has just woken up.
var (
	windowsSilence = 2 * time.Minute // without a byte
	windowsAnswer  = 5 * time.Minute // in all
)

// UnderstandsWindows reports whether a target is a Windows machine over SSH.
func UnderstandsWindows(target string) bool { return strings.HasPrefix(target, targetWindows) }

// CheckWindowsTarget checks the form of such a target without a connection.
func CheckWindowsTarget(target string) error { _, err := parseWindowsTarget(target); return err }

func parseWindowsTarget(target string) (sshTarget, error) {
	rest, ok := strings.CutPrefix(target, targetWindows)
	if !ok {
		return sshTarget{}, fmt.Errorf("target %q: expected ssh+windows://user@host[:port]: %w", redactTarget(target), ErrUnsupportedTarget)
	}
	t, err := parseSSHTarget(targetSSH + rest)
	if err != nil {
		return sshTarget{}, fmt.Errorf("a Windows machine is written ssh+windows://user@host[:port]: %w", err)
	}
	return t, nil
}

// WindowsMachine is a connection to such a machine, after the login.
type WindowsMachine struct {
	id     string
	key    string
	client *ssh.Client
	closer io.Closer
	asked  bool
	log    *model.Tracer
}

// WindowsAnswer is what a machine sent back.
type WindowsAnswer struct {
	Out []byte
	// Err is the start of what came as an error text. It can hold names of the
	// machine and belongs into no report.
	Err []byte
	// Status is the exit status, -1 when the machine sent none.
	Status int
}

// windowsOnly lets the login go on with the SSH server of Microsoft only. Its line
// is "SSH-2.0-OpenSSH_for_Windows_9.5": version.h of github.com/PowerShell/openssh-portable.
func windowsOnly(line string) error {
	if strings.Contains(strings.ToLower(line), "openssh_for_windows") {
		return nil
	}
	return fmt.Errorf("the server says %q, and the SSH server of Windows says OpenSSH_for_Windows. Nothing was asked and no key was offered: %w", printable(line, 80), ErrNotWindows)
}

// OpenWindows connects and logs in. It ends when ctx ends.
func OpenWindows(ctx context.Context, target string, opts OpenOptions) (*WindowsMachine, error) {
	t, err := parseWindowsTarget(target)
	if err != nil {
		return nil, err
	}
	failed := func(err error) (*WindowsMachine, error) { return nil, fmt.Errorf("ssh %s: %w", t.id(), err) }
	cfg, closer, err := sshClientConfig(t, opts)
	if err != nil {
		return failed(err)
	}
	m := &WindowsMachine{id: t.id(), closer: closer}
	check := cfg.HostKeyCallback
	cfg.HostKeyCallback = func(host string, addr net.Addr, key ssh.PublicKey) error {
		if err := check(host, addr, key); err != nil {
			return err
		}
		if cert, ok := key.(*ssh.Certificate); ok {
			key = cert.Key
		}
		m.key = key.Type() + " " + base64.StdEncoding.EncodeToString(key.Marshal())
		return nil
	}
	if ctx.Err() != nil {
		m.release()
		return failed(ctx.Err())
	}
	begin := time.Now()
	conn, err := dialTCP(t.hostPort(), opts)
	TraceDial(opts.Trace, model.TraceSteps, begin, t.hostPort(), conn, err)
	if err != nil {
		m.release()
		return failed(err)
	}
	watch := watchLogin(opts.Trace, opts.SSHKeyName, cfg)
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	_ = conn.SetDeadline(time.Now().Add(opts.connectTimeout()))
	cc, channels, requests, err := ssh.NewClientConn(&greeted{Conn: conn, look: windowsOnly}, t.hostPort(), cfg)
	if err != nil {
		conn.Close()
		m.release()
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		watch.ended(nil, err)
		return failed(err)
	}
	watch.ended(cc, nil)
	_ = conn.SetDeadline(time.Time{})
	m.client, m.log = ssh.NewClient(cc, channels, requests), opts.Trace
	return m, nil
}

func (m *WindowsMachine) release() {
	if m.closer != nil {
		m.closer.Close()
	}
}

// ID is the host, with the port when it is not 22.
func (m *WindowsMachine) ID() string { return m.id }

// HostKey is the key that the machine proved to have: its type and the key in base64,
// as in the first two words of ssh_host_ed25519_key.pub.
func (m *WindowsMachine) HostKey() string { return m.key }

// Close ends the connection.
func (m *WindowsMachine) Close() error {
	defer m.release()
	return m.client.Close()
}

// Ask sends the one word and returns at most so many bytes of the answer. It can be
// called once. No terminal is asked for, no variable is sent and nothing is typed.
func (m *WindowsMachine) Ask(ctx context.Context, word string, most int64) (answer *WindowsAnswer, err error) {
	if m.asked {
		return nil, errors.New("the machine was asked already")
	}
	m.asked = true
	begin := time.Now()
	defer func() { m.trace(begin, word, answer, err) }()
	ctx, end := context.WithCancelCause(ctx)
	defer end(nil)
	// Whatever the library waits for, the end of the connection releases it.
	defer context.AfterFunc(ctx, func() { m.client.Close() })()
	late := func(after time.Duration, what string) *time.Timer {
		return time.AfterFunc(after, func() { end(fmt.Errorf(what, after)) })
	}
	silence := late(windowsSilence, "the machine took the login and then said nothing for %s")
	defer silence.Stop()
	defer late(windowsAnswer, "the machine was not at the end of its answer after %s").Stop()

	out := &capBuffer{limit: most, onOver: func() {
		end(fmt.Errorf("the machine sent more than %d MB. The connection was ended and nothing of it was read: %w", most>>20, ErrTooLarge))
	}}
	said := &firstBytes{most: 4 << 10}
	fail := func(what string, err error) (*WindowsAnswer, error) {
		if cause := context.Cause(ctx); cause != nil {
			return nil, fmt.Errorf("ssh %s: %w", m.id, cause)
		}
		return nil, fmt.Errorf("ssh %s: %s: %w", m.id, what, err)
	}
	session, err := m.client.NewSession()
	if err != nil {
		return fail("the machine opens no session", err)
	}
	defer session.Close()
	moved := func() { silence.Reset(windowsSilence) }
	session.Stdout, session.Stderr = moving{out, moved}, moving{said, moved}
	if err := session.Start(word); err != nil {
		return fail("the machine takes no question", err)
	}
	err = session.Wait()
	answer = &WindowsAnswer{Status: -1}
	var ended *ssh.ExitError
	var none *ssh.ExitMissingError
	switch {
	case context.Cause(ctx) != nil:
		return fail("", nil)
	case err == nil:
		answer.Status = 0
	case errors.As(err, &ended):
		answer.Status = ended.ExitStatus()
	case errors.As(err, &none):
	default:
		return fail("the answer broke off", err)
	}
	answer.Out, answer.Err = out.Bytes(), said.b
	return answer, nil
}

// trace writes down the one question. The part of the word that is new each time is left out.
func (m *WindowsMachine) trace(begin time.Time, word string, a *WindowsAnswer, err error) {
	var res *CommandResult
	if a != nil {
		res = &CommandResult{ExitCode: a.Status, Stdout: a.Out, Stderr: a.Err}
	}
	what, _, _ := strings.Cut(word, "-")
	ran(m.log, begin, []string{what}, res, err)
}

// firstBytes keeps the start of a text and drops the rest.
type firstBytes struct {
	b    []byte
	most int
}

func (f *firstBytes) Write(p []byte) (int, error) {
	if room := f.most - len(f.b); room > 0 {
		f.b = append(f.b, p[:min(room, len(p))]...)
	}
	return len(p), nil
}
