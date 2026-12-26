package collect

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestStranger(t *testing.T) {
	for line, want := range map[string]string{
		"SSH-2.0-Cisco-1.25":                        "Cisco",
		"SSH-1.99-Cisco-1.25":                       "Cisco",
		"SSH-2.0-CISCO_WLC":                         "Cisco",
		"SSH-2.0-Comware-7.1.045":                   "Comware",
		"SSH-2.0--":                                 "Huawei",
		"SSH-2.0-ROSSSH":                            "MikroTik",
		"SSH-2.0-RomSShell_4.62":                    "RomSShell",
		"SSH-2.0-OpenSSH_for_Windows_8.1":           "Windows",
		"SSH-2.0-APACHE-SSHD-2.9.2":                 "Java",
		"SSH-2.0-8.35 FlowSsh: Bitvise SSH Server":  "Bitvise",
		"SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3":    "",
		"SSH-2.0-OpenSSH_8.0":                       "",
		"SSH-2.0-dropbear_2022.83":                  "",
		"SSH-2.0-Go":                                "",
		"SSH-2.0--x":                                "",
		"SSH-2.0":                                   "",
		"Cisco":                                     "",
		"SSH-2.0-OpenSSH_9.2p1 runs beside a Cisco": "",
	} {
		if got := stranger(line); (want == "") != (got == "") || !strings.Contains(got, want) {
			t.Errorf("%s: %q, want %q", line, got, want)
		}
	}
}

// fakeDevice accepts connections, says its greeting and writes down every byte that
// it gets.
func fakeDevice(t *testing.T, greeting string) (address string, got func() string) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	heard := make(chan string, 1)
	go func() {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.WriteString(conn, greeting)
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		all, _ := io.ReadAll(bufio.NewReader(conn))
		heard <- string(all)
	}()
	return l.Addr().String(), func() string {
		select {
		case s := <-heard:
			return s
		case <-time.After(5 * time.Second):
			t.Fatal("the device heard nothing")
			return ""
		}
	}
}

// A switch gets no Unix command, no key and no user name: nothing but the first
// line that every SSH program sends.
func TestAFakeSwitchGetsNoCommand(t *testing.T) {
	for name, greeting := range map[string]string{
		"at once":                 "SSH-2.0-Cisco-1.25\r\n",
		"without carriage return": "SSH-1.99-Cisco-1.25\n",
		"after other lines":       "Welcome\r\nSSH is watched\r\nSSH-2.0-Cisco-1.25\r\n",
		"with more behind it":     "SSH-2.0-Cisco-1.25\r\n" + strings.Repeat("\x00", 600),
	} {
		t.Run(name, func(t *testing.T) {
			address, got := fakeDevice(t, greeting)
			_, signer, _ := ed25519.GenerateKey(rand.Reader)
			host, port, _ := net.SplitHostPort(address)
			tr, err := Open("ssh://secretuser@"+net.JoinHostPort(host, port), OpenOptions{SSHSigner: signer, SSHInsecureHostKey: true, ConnectTimeout: 3 * time.Second})
			if err == nil {
				tr.Close()
				t.Fatal("the connection was opened")
			}
			if !errors.Is(err, ErrNotUnix) || !strings.Contains(err.Error(), "a Cisco device") {
				t.Errorf("error %v", err)
			}
			if heard := got(); heard != "SSH-2.0-provaset\r\n" {
				t.Errorf("the device was sent %q", heard)
			}
		})
	}
}

func TestAGreetingThatIsHostile(t *testing.T) {
	for name, greeting := range map[string]string{
		"no line at all":     strings.Repeat("a", 40<<10),
		"many lines":         strings.Repeat("hello\r\n", 9000),
		"control characters": "SSH-2.0-Cisco-\x1b[31m\x07\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			address, _ := fakeDevice(t, greeting)
			_, signer, _ := ed25519.GenerateKey(rand.Reader)
			_, err := Open("ssh://u@"+address, OpenOptions{SSHSigner: signer, SSHInsecureHostKey: true, ConnectTimeout: 2 * time.Second})
			if err == nil {
				t.Fatal("the connection was opened")
			}
			if strings.ContainsAny(err.Error(), "\x1b\x07") || len(err.Error()) > 1000 {
				t.Errorf("the error repeats what the device sent: %q", err)
			}
		})
	}
}

// The line may come in pieces of any size, as a network cuts it.
func TestAGreetingInPieces(t *testing.T) {
	const text = "banner\r\nSSH-2.0-Comware-7.1.045\r\nrest"
	for size := 1; size <= len(text); size++ {
		a, b := net.Pipe()
		go func() { _, _ = io.WriteString(b, text); b.Close() }()
		g := &greeted{Conn: a}
		buf := make([]byte, size)
		var err error
		for err == nil {
			_, err = g.Read(buf)
		}
		if !errors.Is(err, ErrNotUnix) {
			t.Errorf("pieces of %d: %v", size, err)
		}
		if _, again := g.Read(buf); !errors.Is(again, ErrNotUnix) {
			t.Errorf("pieces of %d: the next read says %v", size, again)
		}
		a.Close()
	}
}
