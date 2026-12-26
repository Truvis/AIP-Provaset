// Package sshtest plays the command line of a device over SSH, an honest one or one that
// lies. It is for tests and for the lab, and the scanner does not contain it.
package sshtest

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// Device is one device.
type Device struct {
	User    string
	Key     ssh.PublicKey     // the key that may log in
	Banner  string            // before the first prompt
	Prompt  string            // "fw1 # "
	Answers map[string]string // by the command
	Echo    bool              // the device writes back what was typed
	Page    int               // lines on one page, 0 for no pager
	Pager   string            // "--More--"

	// How it lies.
	Silent       bool          // no answer to a command
	Endless      string        // this, again and again, in the place of an answer
	Wait         time.Duration // between two pieces of an answer
	Later        string        // another prompt after the first command
	ForeverPager bool          // the pager comes again and again
	Greeting     string        // this in the place of a prompt
	Slow         bool          // it takes the connection and says nothing
	Half         bool          // it takes every right signature and says that it wants one more

	signer ssh.Signer
	l      net.Listener
	mu     sync.Mutex
	typed  []byte
	logins int
	signed int
}

// Start listens on an address, "127.0.0.1:0" for a free port of this machine.
func (d *Device) Start(address string) (net.Addr, error) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	if d.signer, err = ssh.NewSignerFromSigner(key); err != nil {
		return nil, err
	}
	if d.l, err = net.Listen("tcp", address); err != nil {
		return nil, err
	}
	go func() {
		for {
			conn, err := d.l.Accept()
			if err != nil {
				return
			}
			go d.serve(conn)
		}
	}()
	return d.l.Addr(), nil
}

// Close ends it.
func (d *Device) Close() { d.l.Close() }

// Fingerprint is its host key as "ssh-keygen -l" prints it.
func (d *Device) Fingerprint() string { return ssh.FingerprintSHA256(d.signer.PublicKey()) }

// Typed returns every key that somebody pressed, and how many logins were tried.
func (d *Device) Typed() (string, int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return string(d.typed), d.logins
}

// Signed returns how many right signatures it got from a login that it never finished.
func (d *Device) Signed() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.signed
}

func (d *Device) serve(conn net.Conn) {
	defer conn.Close()
	if d.Slow {
		io.Copy(io.Discard, conn)
		return
	}
	config := &ssh.ServerConfig{ServerVersion: "SSH-2.0-device", PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		d.mu.Lock()
		d.logins++
		d.mu.Unlock()
		if c.User() != d.User || d.Key == nil || !bytes.Equal(key.Marshal(), d.Key.Marshal()) {
			return nil, errors.New("no")
		}
		return nil, nil
	}}
	if d.Half {
		var again ssh.ServerAuthCallbacks
		again.PublicKeyCallback = config.PublicKeyCallback
		config.VerifiedPublicKeyCallback = func(ssh.ConnMetadata, ssh.PublicKey, *ssh.Permissions, string) (*ssh.Permissions, error) {
			d.mu.Lock()
			d.signed++
			d.mu.Unlock()
			return nil, &ssh.PartialSuccessError{Next: again}
		}
	}
	config.AddHostKey(d.signer)
	_, channels, requests, err := ssh.NewServerConn(conn, config)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(requests)
	for c := range channels {
		if c.ChannelType() != "session" {
			c.Reject(ssh.UnknownChannelType, "")
			continue
		}
		channel, asked, err := c.Accept()
		if err != nil {
			return
		}
		go func() {
			for r := range asked {
				r.Reply(r.Type == "pty-req" || r.Type == "shell" || r.Type == "exec", nil)
				switch r.Type {
				case "shell":
					go d.shell(channel)
				case "exec":
					go d.run(channel, r.Payload)
				}
			}
		}()
	}
}

// run answers one command without a terminal.
func (d *Device) run(c ssh.Channel, payload []byte) {
	defer c.Close()
	var command struct{ Line string }
	if ssh.Unmarshal(payload, &command) != nil {
		return
	}
	d.mu.Lock()
	d.typed = append(append(d.typed, command.Line...), '\n')
	d.mu.Unlock()
	if d.Silent {
		io.Copy(io.Discard, c)
		return
	}
	for d.Endless != "" {
		if _, err := io.WriteString(c, d.Endless); err != nil {
			return
		}
	}
	answer, ok := d.Answers[command.Line]
	status := struct{ N uint32 }{}
	if !ok {
		answer, status.N = "Unknown command.\n", 1
	}
	io.WriteString(c, answer)
	c.SendRequest("exit-status", false, ssh.Marshal(&status))
}

func (d *Device) key(c ssh.Channel) (byte, error) {
	b := make([]byte, 1)
	if _, err := c.Read(b); err != nil {
		return 0, err
	}
	d.mu.Lock()
	d.typed = append(d.typed, b[0])
	d.mu.Unlock()
	return b[0], nil
}

func (d *Device) shell(c ssh.Channel) {
	defer c.Close()
	io.WriteString(c, d.Banner)
	if d.Greeting != "" {
		io.WriteString(c, d.Greeting)
		for {
			if _, err := d.key(c); err != nil {
				return
			}
		}
	}
	prompt := d.Prompt
	io.WriteString(c, prompt)
	var line []byte
	for {
		b, err := d.key(c)
		if err != nil {
			return
		}
		if d.Echo {
			io.WriteString(c, strings.ReplaceAll(string(b), "\n", "\r\n"))
		}
		if b != '\n' {
			line = append(line, b)
			continue
		}
		command := string(line)
		line = nil
		if d.Silent {
			continue
		}
		for d.Endless != "" {
			if _, err := io.WriteString(c, d.Endless); err != nil {
				return
			}
			time.Sleep(d.Wait)
		}
		answer, ok := d.Answers[command]
		if !ok {
			answer = "Unknown command.\n"
		}
		if !d.write(c, answer) {
			return
		}
		if d.Later != "" {
			prompt = d.Later
		}
		io.WriteString(c, prompt)
	}
}

// write sends an answer, page by page where the device has a pager.
func (d *Device) write(c ssh.Channel, answer string) bool {
	n := 0
	for line := range strings.Lines(answer) {
		io.WriteString(c, strings.TrimSuffix(line, "\n")+"\r\n")
		time.Sleep(d.Wait)
		for n++; d.Page > 0 && n >= d.Page || d.ForeverPager; {
			io.WriteString(c, d.Pager)
			b, err := d.key(c)
			if err != nil || b == 'q' {
				return err == nil
			}
			io.WriteString(c, "\r"+strings.Repeat(" ", len(d.Pager))+"\r")
			if n = 0; !d.ForeverPager {
				break
			}
		}
	}
	return true
}
