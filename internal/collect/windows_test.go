package collect

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"provaset/internal/collect/windowstest"
)

func windowsLogin(t *testing.T, m *windowstest.Machine) (target string, opts OpenOptions) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if m.Key, err = ssh.NewPublicKey(public); err != nil {
		t.Fatal(err)
	}
	host := m.Start(t)
	return "ssh+windows://provaset@" + host, OpenOptions{SSHSigner: crypto.Signer(private), ConnectTimeout: 5 * time.Second,
		SSHHostKey: func(_ context.Context, _, _ string, key []byte) error {
			if !slices.Equal(key, m.HostKey().Marshal()) {
				return errors.New("another key")
			}
			return nil
		}}
}

func TestAWindowsMachineGetsOneWord(t *testing.T) {
	m := &windowstest.Machine{Answer: func(asked string) (string, string, int) { return "<" + asked + ">", "a text", 3 }}
	target, opts := windowsLogin(t, m)
	w, err := OpenWindows(context.Background(), target, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if w.HostKey() != m.PublicKey() || !strings.HasPrefix(w.ID(), "127.0.0.1:") {
		t.Errorf("%q %q", w.HostKey(), w.ID())
	}
	a, err := w.Ask(context.Background(), "facts-1", 100)
	if err != nil || string(a.Out) != "<facts-1>" || string(a.Err) != "a text" || a.Status != 3 {
		t.Errorf("%+v %v", a, err)
	}
	if _, err := w.Ask(context.Background(), "facts-2", 100); err == nil {
		t.Error("a second question was sent")
	}
	// No terminal, no variable, no other channel, and one signature.
	if asked, signed := m.Asked(); !slices.Equal(asked, []string{"exec facts-1"}) || signed != 1 {
		t.Errorf("%q, %d signatures", asked, signed)
	}
}

func TestAWindowsMachineThatDoesNotAnswerWell(t *testing.T) {
	was, wasAll := windowsSilence, windowsAnswer
	t.Cleanup(func() { windowsSilence, windowsAnswer = was, wasAll })
	windowsSilence, windowsAnswer = 200*time.Millisecond, 700*time.Millisecond
	long := strings.Repeat("0123456789abcdef", 1<<12)
	for name, c := range map[string]struct {
		m    *windowstest.Machine
		want string
	}{
		"says nothing":                 {&windowstest.Machine{Hangs: true}, "said nothing for 200ms"},
		"does not take the question":   {&windowstest.Machine{Mute: true}, "said nothing for 200ms"},
		"sends 200 MB":                 {&windowstest.Machine{Endless: long}, "sent more than 1 MB"},
		"wants a second login":         {&windowstest.Machine{Half: true}, "the login was sent once"},
		"is a Linux host":              {&windowstest.Machine{Greeting: "SSH-2.0-OpenSSH_9.2p1 Debian-2"}, "Nothing was asked and no key was offered"},
		"is a Windows with a Bitvise":  {&windowstest.Machine{Greeting: "SSH-2.0-9.31 FlowSsh: Bitvise SSH Server (WinSSHD)"}, "no Windows answers"},
		"does not know the account":    {&windowstest.Machine{User: "somebody"}, "unable to authenticate"},
		"gives a letter now and then":  {&windowstest.Machine{Answer: nil, Hangs: true}, "said nothing"},
		"ends without a status":        {&windowstest.Machine{Answer: func(string) (string, string, int) { return "x", "", -1 }}, ""},
		"sends an endless error text":  {&windowstest.Machine{Answer: func(string) (string, string, int) { return "x", long, 0 }}, ""},
		"has a newer server of GitHub": {&windowstest.Machine{Greeting: "SSH-2.0-OpenSSH_for_Windows_10.6 Win32-OpenSSH-GitHub", Answer: func(string) (string, string, int) { return "x", "", 0 }}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			target, opts := windowsLogin(t, c.m)
			begin := time.Now()
			w, err := OpenWindows(context.Background(), target, opts)
			var a *WindowsAnswer
			if err == nil {
				defer w.Close()
				a, err = w.Ask(context.Background(), "facts-1", 1<<20)
			}
			switch {
			case c.want == "" && (err != nil || string(a.Out) != "x" || len(a.Err) > 4<<10):
				t.Errorf("%+v %v", a, err)
			case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
				t.Errorf("%v", err)
			}
			if sent := c.m.Sent(); sent > 8<<20 { // the window of SSH, and what was on its way
				t.Errorf("%d bytes were taken", sent)
			}
			if name == "ends without a status" && a.Status != -1 {
				t.Error("a missing status looks like a good one")
			}
			if time.Since(begin) > 10*time.Second {
				t.Errorf("it took %s", time.Since(begin))
			}
			if _, signed := c.m.Asked(); signed > 1 {
				t.Errorf("%d logins", signed)
			}
		})
	}
}

// Nothing is sent before the host key is the approved one, and the server learns no name.
func TestAWindowsMachineWithAnotherHostKey(t *testing.T) {
	m := &windowstest.Machine{Answer: func(string) (string, string, int) { return "x", "", 0 }}
	target, opts := windowsLogin(t, m)
	opts.SSHHostKey = func(context.Context, string, string, []byte) error { return ErrHostKeyMismatch }
	if _, err := OpenWindows(context.Background(), target, opts); !errors.Is(err, ErrHostKeyMismatch) {
		t.Error(err)
	}
	if asked, signed := m.Asked(); len(asked) != 0 || signed != 0 {
		t.Errorf("%q, %d", asked, signed)
	}
}

func TestTheEndOfAScanEndsTheConnection(t *testing.T) {
	m := &windowstest.Machine{Hangs: true}
	target, opts := windowsLogin(t, m)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	w, err := OpenWindows(ctx, target, opts)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Ask(ctx, "facts-1", 100); !errors.Is(err, context.DeadlineExceeded) {
		t.Error(err)
	}
	// A server that takes the connection and never greets.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	ctx, cancel = context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if _, err := OpenWindows(ctx, "ssh+windows://provaset@"+l.Addr().String(), opts); !errors.Is(err, context.DeadlineExceeded) {
		t.Error(err)
	}
}

func TestWindowsTargets(t *testing.T) {
	for _, good := range []string{"ssh+windows://provaset@192.0.2.7", "ssh+windows://provaset@pc1.example.org:2222", "ssh+windows://provaset@[2001:db8::7]:22"} {
		if err := CheckWindowsTarget(good); err != nil || !UnderstandsWindows(good) || Understands(good) {
			t.Errorf("%s: %v", good, err)
		}
	}
	for _, bad := range []string{"ssh+windows://192.0.2.7", "ssh+windows://provaset:secret@192.0.2.7", "ssh+windows://provaset@192.0.2.7/x", "ssh+windows://provaset@", "ssh+windows://provaset@h:99999", "ssh://provaset@h"} {
		err := CheckWindowsTarget(bad)
		if err == nil || strings.Contains(err.Error(), "secret") {
			t.Errorf("%s: %v", bad, err)
		}
	}
	if err := unixOnly("SSH-2.0-OpenSSH_for_Windows_9.5"); !errors.Is(err, ErrNotUnix) || !strings.Contains(err.Error(), "ssh+windows://") {
		t.Error(err)
	}
}
