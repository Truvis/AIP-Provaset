// Package windowstest plays the SSH server of a Windows machine that Prepare-ProvasetTarget.ps1
// has set up, an honest one or one that lies. It is for tests, and the scanner does not contain it.
package windowstest

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// Greeting is what the SSH server of Windows says first.
const Greeting = "SSH-2.0-OpenSSH_for_Windows_9.5"

// Machine is one machine.
type Machine struct {
	Address  string // where it listens, "" for a free port of 127.0.0.1
	User     string
	Key      ssh.PublicKey // the key that may log in
	Greeting string        // "" for the one of Windows

	// Answer gets what was asked and returns what the program prints, as an answer and as an error
	// text, and its status. -1 sends no status.
	Answer func(asked string) (out, err string, status int)
	// Endless is sent again and again in the place of an answer, until the other side ends it.
	Endless string
	Hangs   bool // it takes the question and says nothing
	Mute    bool // it does not even say whether it takes the question
	Half    bool // it takes every right signature and says that it wants one more

	signer ssh.Signer
	l      net.Listener
	mu     sync.Mutex
	asked  []string // "exec facts-...", and everything else that somebody wanted
	signed int
	sent   int // bytes of an endless answer
}

// Sent returns how much of an endless answer went out before the other side ended it.
func (m *Machine) Sent() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.sent
}

// Start listens on this machine and ends with the test.
func (m *Machine) Start(t interface {
	Helper()
	Fatal(...any)
	Cleanup(func())
}) (host string) {
	t.Helper()
	if m.Greeting == "" {
		m.Greeting = Greeting
	}
	if m.User == "" {
		m.User = "provaset"
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if m.signer, err = ssh.NewSignerFromSigner(key); err != nil {
		t.Fatal(err)
	}
	if m.Address == "" {
		m.Address = "127.0.0.1:0"
	}
	if m.l, err = net.Listen("tcp", m.Address); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.l.Close() })
	go func() {
		for {
			conn, err := m.l.Accept()
			if err != nil {
				return
			}
			go m.serve(conn)
		}
	}()
	return m.l.Addr().String()
}

// PublicKey is its host key as the first two words of ssh_host_ed25519_key.pub.
func (m *Machine) PublicKey() string {
	k := m.signer.PublicKey()
	return k.Type() + " " + base64.StdEncoding.EncodeToString(k.Marshal())
}

// HostKey is its host key.
func (m *Machine) HostKey() ssh.PublicKey { return m.signer.PublicKey() }

// Asked returns everything that was asked after the login, and the number of right signatures.
func (m *Machine) Asked() ([]string, int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string{}, m.asked...), m.signed
}

func (m *Machine) note(what string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.asked = append(m.asked, what)
}

func (m *Machine) serve(conn net.Conn) {
	defer conn.Close()
	config := &ssh.ServerConfig{ServerVersion: m.Greeting}
	look := func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		if c.User() != m.User || m.Key == nil || !bytes.Equal(key.Marshal(), m.Key.Marshal()) {
			return nil, errors.New("no")
		}
		return nil, nil
	}
	config.PublicKeyCallback = look
	config.VerifiedPublicKeyCallback = func(ssh.ConnMetadata, ssh.PublicKey, *ssh.Permissions, string) (*ssh.Permissions, error) {
		m.mu.Lock()
		m.signed++
		m.mu.Unlock()
		if m.Half {
			return nil, &ssh.PartialSuccessError{Next: ssh.ServerAuthCallbacks{PublicKeyCallback: look}}
		}
		return nil, nil
	}
	config.AddHostKey(m.signer)
	_, channels, requests, err := ssh.NewServerConn(conn, config)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(requests)
	for c := range channels {
		if c.ChannelType() != "session" {
			m.note("channel " + c.ChannelType())
			c.Reject(ssh.Prohibited, "")
			continue
		}
		channel, wanted, err := c.Accept()
		if err != nil {
			return
		}
		go func() {
			for r := range wanted {
				if r.Type != "exec" {
					m.note(r.Type)
					r.Reply(false, nil)
					continue
				}
				var command struct{ Line string }
				if ssh.Unmarshal(r.Payload, &command) != nil {
					return
				}
				m.note("exec " + command.Line)
				if m.Mute {
					continue
				}
				r.Reply(true, nil)
				if m.Hangs || m.Answer == nil && m.Endless == "" {
					continue
				}
				go func() {
					defer channel.Close()
					for m.Endless != "" {
						n, err := io.WriteString(channel, m.Endless)
						m.mu.Lock()
						m.sent += n
						m.mu.Unlock()
						if err != nil {
							return
						}
					}
					out, text, status := m.Answer(command.Line)
					io.WriteString(channel.Stderr(), text)
					if _, err := io.WriteString(channel, out); err != nil {
						return
					}
					if status >= 0 {
						channel.SendRequest("exit-status", false, ssh.Marshal(struct{ N uint32 }{uint32(status)}))
					}
				}()
			}
		}()
	}
}

// Document reads a recorded file and makes one of it that the task of a machine could have written:
// as SYSTEM, at a time, with the host keys. change can alter it further, nil leaves it.
func Document(file string, at time.Time, keys []string, change func(doc, answers map[string]any)) (string, error) {
	raw, err := os.ReadFile(file)
	if err != nil {
		return "", err
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return "", err
	}
	delete(doc, "test")
	delete(doc, "replaced")
	doc["recorder"] = map[string]any{"name": "read-provasetfacts", "version": "1.4"}
	doc["account"], doc["collected_at"], doc["host_keys"] = "system", at.UTC().Format(time.RFC3339), keys
	answers := doc["answers"].(map[string]any)
	ok := func(v bool) map[string]any { return map[string]any{"state": "ok", "value": v} }
	for _, id := range []string{"facts", "program", "ssh_config", "ssh_key"} {
		answers["guard."+id+"_writable_by_others"] = ok(false)
	}
	for _, id := range []string{"block_present", "force_command", "permit_tty_no", "tcp_forwarding_no", "only_public_key"} {
		answers["ssh."+id] = ok(true)
	}
	if change != nil {
		change(doc, answers)
	}
	out, err := json.MarshalIndent(doc, "", " ")
	return string(out), err
}

// Send is what Send-ProvasetFacts.ps1 prints for a question.
func Send(asked, document string, clock time.Time) string {
	return SendAfter(asked, document, clock, "ok")
}

// SendAfter is the same with the word about the last reading: "ok" or the kind of an error.
func SendAfter(asked, document string, clock time.Time, last string) string {
	once := strings.TrimPrefix(asked, "facts-")
	text := fmt.Sprintf("-----BEGIN PROVASET FACTS 2 %s %s %s-----\n%s\n-----END PROVASET FACTS %s-----\n", once, clock.UTC().Format(time.RFC3339), last, document, once)
	return strings.ReplaceAll(text, "\n", "\r\n")
}
