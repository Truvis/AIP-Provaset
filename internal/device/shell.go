package device

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"provaset/internal/model"
	"provaset/internal/onelogin"
)

// The command line of a device over SSH (docs/PLATFORMS.md sections 3.3 and 3.4).
//
// The scanner behaves like a careful person at a terminal. It logs in once, with a key and
// never with a password, and only when the host key is the approved one. It waits for the
// prompt, types one command of the table, waits for the same prompt again, and leaves. What
// it types is a constant of the table: no line is ever made out of an answer, of the target
// or of the content. A pager gets a blank. Any other prompt than the first one, as that of
// a configuration mode, ends the session before another key is pressed.

// Limits of one session.
const (
	shellTime    = 90 * time.Second
	greetingTime = 20 * time.Second       // until the first prompt
	commandTime  = 30 * time.Second       // for one command
	quietTime    = 250 * time.Millisecond // a line that stays unfinished for so long can be a prompt
	shellBytes   = 256 << 10              // for one command, and for the greeting
	maxPages     = 60                     // blanks for a pager
	shellColumns = 200
	shellRows    = 200 // most answers fit, and then no pager comes
)

// shellSystem is the command line of one kind of device.
type shellSystem struct {
	prompt   *regexp.Regexp // the whole line that waits for a command, without the right to change something
	commands []string       // constants, in their order
	// direct sends each command by itself, without a terminal. It is for a system with a
	// shell of Unix: a terminal would leave the typed line in its history file.
	direct bool
	read   func(answers []string) (reading, error)
}

// pagers are what a device writes when a page is full, at the end of the screen.
var pagers = regexp.MustCompile(`(?i)^\s*(?:-+ ?\(?more(?: [0-9]{1,3}%)?\)? ?-+.*|<-+ ?more ?-+>|lines [0-9]+-[0-9]+(?: .*)?|:)\s*$`)

// configuring is a prompt from which something could be changed.
var configuring = regexp.MustCompile(`\(conf|\[edit|(?i)password`)

// somePrompt is a line that looks like a prompt, whatever the device is.
var somePrompt = regexp.MustCompile(`^\S.{0,120}[>#$%:]\s?$`)

func shellWay(name string) Way {
	scheme := "ssh+" + name
	return Way{
		Prefix: scheme + "://", Transport: model.TransportSSH,
		Check: func(text string) error { _, err := parseTarget(text, scheme, true, "22"); return err },
		Uses:  Uses{HostKey: true},
		Read: func(ctx context.Context, text string, o Options) (*model.Facts, error) {
			return readShell(ctx, text, scheme, shellSystems[name], o)
		},
	}
}

func readShell(ctx context.Context, text, scheme string, s shellSystem, o Options) (*model.Facts, error) {
	ctx, cancel := context.WithTimeout(ctx, shellTime)
	defer cancel()
	to, err := parseTarget(text, scheme, true, "22")
	if err != nil {
		return nil, err
	}
	access, err := o.access(text)
	if err != nil {
		return nil, err
	}
	client, err := login(ctx, to, access, o)
	if err != nil {
		return nil, err
	}
	defer client.Close()
	stop := context.AfterFunc(ctx, func() { client.Close() })
	defer stop()
	ask := converse
	if s.direct {
		ask = runEach
	}
	answers, err := ask(ctx, client, s)
	if err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("the device did not finish in time: %w", ctx.Err())
		}
		return nil, err
	}
	r, err := s.read(answers)
	if err != nil {
		return nil, err
	}
	return r.facts(to.id("22"), model.TransportSSH, model.ReadSSH, true)
}

// login opens the one connection. The host key is compared before the scanner says who it is.
func login(ctx context.Context, to target, a Access, o Options) (*ssh.Client, error) {
	var who *IdentityError
	var once onelogin.Once
	config := &ssh.ClientConfig{
		User: to.user, Timeout: connectTime, ClientVersion: "SSH-2.0-provaset",
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			switch shown := ssh.FingerprintSHA256(key); {
			case len(a.HostKeys) == 0:
				who = &IdentityError{ErrNotApproved, whatHostKey, shown}
			case !slices.Contains(a.HostKeys, shown):
				who = &IdentityError{ErrChanged, whatHostKey, shown}
			default:
				return nil
			}
			return who
		},
	}
	if len(a.HostKeys) > 0 {
		if a.Key == nil {
			return nil, errors.New("no key is stored for the login to this device")
		}
		signer, err := ssh.NewSignerFromSigner(a.Key)
		if err != nil {
			return nil, errors.New("the stored key cannot be used for SSH")
		}
		config.Auth = []ssh.AuthMethod{ssh.PublicKeys(once.Signers(signer)...)}
	}
	conn, err := o.dial(ctx, "tcp", to.hostPort())
	if err != nil {
		return nil, errors.New(clean(err.Error(), 300))
	}
	// A device that says nothing, or one letter now and then, would hold the handshake.
	conn.SetDeadline(time.Now().Add(greetingTime))
	c, channels, requests, err := ssh.NewClientConn(conn, to.hostPort(), config)
	switch {
	case who != nil:
		conn.Close()
		return nil, who
	case err != nil:
		conn.Close()
		// A device that took the key and wants more is one that does not let the scanner in.
		if strings.Contains(err.Error(), "unable to authenticate") || errors.Is(err, onelogin.ErrTwice) {
			return nil, fmt.Errorf("%w. It is not tried again in this scan", ErrRefused)
		}
		return nil, errors.New("the SSH connection failed: " + clean(err.Error(), 200))
	}
	conn.SetDeadline(time.Time{})
	return ssh.NewClient(c, channels, requests), nil
}

// converse types the commands and returns what the device answered to each.
func converse(ctx context.Context, client *ssh.Client, s shellSystem) ([]string, error) {
	session, err := client.NewSession()
	if err != nil {
		return nil, errors.New("the device opens no session")
	}
	defer session.Close()
	in, err := session.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := session.StdoutPipe()
	if err != nil {
		return nil, err
	}
	// No echo is asked for: the answers are easier to read, and most devices echo anyway.
	if err := session.RequestPty("vt100", shellRows, shellColumns, ssh.TerminalModes{ssh.ECHO: 0}); err != nil {
		return nil, errors.New("the device gives no terminal")
	}
	if err := session.Shell(); err != nil {
		return nil, errors.New("the device gives no command line")
	}
	t := &terminal{in: in, pieces: make(chan []byte, 16)}
	go func() {
		defer close(t.pieces)
		for {
			b := make([]byte, 4096)
			n, err := out.Read(b)
			if n > 0 {
				select {
				case t.pieces <- b[:n]:
				case <-ctx.Done():
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	if _, err := t.wait(ctx, greetingTime, s.prompt); err != nil {
		return nil, fmt.Errorf("before the first command: %w", err)
	}
	answers := make([]string, 0, len(s.commands))
	for _, command := range s.commands {
		t.start()
		if _, err := io.WriteString(in, command+"\n"); err != nil {
			return nil, errors.New("the device closed the session")
		}
		text, err := t.wait(ctx, commandTime, nil)
		if err != nil {
			return nil, fmt.Errorf("after the command %q: %w", command, err)
		}
		answers = append(answers, text)
	}
	return answers, nil
}

// runEach runs each command in a session of its own and returns what it wrote.
func runEach(ctx context.Context, client *ssh.Client, s shellSystem) ([]string, error) {
	var answers []string
	for _, command := range s.commands {
		session, err := client.NewSession()
		if err != nil {
			return nil, errors.New("the device opens no session")
		}
		out := &limited{most: shellBytes, over: func() { client.Close() }}
		session.Stdout = out // what it says about errors is not needed, and is dropped
		if err := session.Start(command); err != nil {
			session.Close()
			return nil, errors.New("the device does not run the command")
		}
		done := make(chan error, 1)
		go func() { done <- session.Wait() }()
		select {
		case err = <-done:
		case <-time.After(commandTime):
			err = errors.New("no answer came in time")
			client.Close()
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		session.Close()
		var ended *ssh.ExitError
		switch {
		case out.full():
			return nil, fmt.Errorf("after the command %q: the answer is longer than %d bytes", command, shellBytes)
		case errors.As(err, &ended):
			return nil, fmt.Errorf("the command %q ended with the status %d. The account may not be allowed to ask for the version", command, ended.ExitStatus())
		case err != nil:
			return nil, fmt.Errorf("after the command %q: the device broke off or did not answer in time", command)
		}
		answers = append(answers, out.String())
	}
	return answers, nil
}

// limited keeps the first bytes of an answer, and ends a longer one.
type limited struct {
	mu   sync.Mutex
	b    []byte
	most int
	over func()
}

func (l *limited) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.b) <= l.most {
		l.b = append(l.b, p...)
		if len(l.b) > l.most {
			go l.over()
		}
	}
	return len(p), nil
}

func (l *limited) full() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.b) > l.most
}

func (l *limited) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return string(l.b)
}

// terminal is the screen of the session.
type terminal struct {
	in     io.Writer
	pieces chan []byte
	prompt string // the first one. Every later one has to be the same
	screen screen
	bytes  int
}

func (t *terminal) start() { t.screen, t.bytes = screen{}, 0 }

// wait reads until the device waits for a command. first is the form of its prompt, and
// nil means that the known one has to come back.
func (t *terminal) wait(ctx context.Context, most time.Duration, first *regexp.Regexp) (string, error) {
	end := time.NewTimer(most)
	defer end.Stop()
	quiet := time.NewTicker(quietTime)
	defer quiet.Stop()
	pages, still := 0, 0
	for {
		select {
		case piece, open := <-t.pieces:
			if !open {
				return "", errors.New("the device closed the session")
			}
			if t.bytes += len(piece); t.bytes > shellBytes {
				return "", fmt.Errorf("the answer is longer than %d bytes", shellBytes)
			}
			t.screen.write(piece)
			still = 0
			quiet.Reset(quietTime)
			continue
		case <-end.C:
			return "", errors.New("no prompt came back in time")
		case <-ctx.Done():
			return "", ctx.Err()
		case <-quiet.C:
			still++
		}
		line := t.screen.unfinished()
		switch {
		case pagers.MatchString(line):
			if pages++; pages > maxPages {
				return "", fmt.Errorf("the answer has more than %d pages", maxPages)
			}
			t.screen.drop()
			if _, err := io.WriteString(t.in, " "); err != nil {
				return "", errors.New("the device closed the session")
			}
		case configuring.MatchString(line):
			return "", errors.New("the device asks for something else than a command. Nothing was typed")
		case first != nil && first.MatchString(line):
			t.prompt = line
			return t.screen.text(), nil
		case first == nil && line == t.prompt:
			return t.screen.text(), nil
		case still >= 8 && somePrompt.MatchString(line):
			// An answer that stops for a moment in such a line goes on. A prompt stays.
			return "", errors.New("the device shows another prompt than the expected one. Nothing more was typed")
		}
	}
}

// screen turns what a device writes for a terminal into lines: a carriage return and a
// backspace go back in the line, and what comes then stands over it. Colours and other
// orders to a terminal are left out.
type screen struct {
	lines  []string
	line   []byte
	at     int
	escape []byte // an order that is not complete yet
}

var orders = regexp.MustCompile(`^\x1b(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[()][A-Za-z0-9]|[=>A-Z78])`)

func (s *screen) write(piece []byte) {
	b := append(s.escape, piece...)
	s.escape = nil
	for i := 0; i < len(b); {
		switch c := b[i]; {
		case c == 0x1b:
			if m := orders.Find(b[i:]); m != nil {
				i += len(m)
				continue
			}
			if len(b)-i < 64 { // it goes on in the next piece
				s.escape = bytes.Clone(b[i:])
				return
			}
		case c == '\n':
			s.lines = append(s.lines, string(s.line))
			s.line, s.at = nil, 0
		case c == '\r':
			s.at = 0
		case c == '\b':
			s.at = max(s.at-1, 0)
		case c == '\t' || c >= ' ' && c != 0x7f:
			if c == '\t' {
				c = ' '
			}
			if s.at < len(s.line) {
				s.line[s.at] = c
			} else {
				s.line = append(s.line, c)
			}
			s.at++
		}
		i++
	}
}

// unfinished is the line on which the device stopped, without the blanks that a pager
// leaves behind it.
func (s *screen) unfinished() string {
	line := strings.TrimRight(string(s.line), " ")
	if s.at > len(line) && len(line) > 0 {
		line += " " // "fw1 # " and "fw1 #" are the same prompt, and a blank says that it waits
	}
	return line
}

// drop forgets the line of a pager.
func (s *screen) drop() { s.line, s.at = nil, 0 }

func (s *screen) text() string { return strings.Join(s.lines, "\n") }
