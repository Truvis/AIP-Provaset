package device

import (
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Access is what a person has allowed for one device: which identity it has, and with
// what the scanner may log in. An empty one is a device that nobody has looked at.
type Access struct {
	// Keys are the approved public keys of its certificate, "sha256/" and the base64 text
	// of the digest of the key (RFC 7469 section 2.4 writes them so). One has to fit.
	Keys []string
	// Authority is the other form of an approval: the certificate is issued by one of
	// these for the name in the target. It is for makers whose certificates are renewed.
	Authority *x509.CertPool
	// HostKeys are the approved SSH host keys, as "ssh-keygen -l" prints them:
	// "SHA256:" and the base64 text of the digest without padding.
	HostKeys []string
	// Engine is the approved engine id of SNMP.
	Engine []byte

	// Auth and Privacy name the algorithms of the SNMPv3 user, and the two secrets
	// belong to them. The user stands in the target.
	Auth, Privacy             string
	AuthSecret, PrivacySecret Secret
	// Password is for the few devices that offer nothing else (docs/PLATFORMS.md 3.1).
	Password Secret
	// Key signs the login over SSH.
	Key crypto.Signer
}

// certified reports whether a person approved a certificate, in one of the two forms.
func (a *Access) certified() bool { return len(a.Keys) > 0 || a.Authority != nil }

// Secret is a password. No way of printing shows it: it stands in no log, no error
// text and no document, also when somebody prints the structure that holds it.
//
// The value lies behind a pointer, because the verb %p prints the fields of a structure
// without asking its methods.
type Secret struct{ held *[]byte }

// NewSecret takes a copy of the value.
func NewSecret(value []byte) Secret {
	held := slices.Clone(value)
	return Secret{&held}
}

// Empty reports whether there is none.
func (s Secret) Empty() bool { return len(s.bytes()) == 0 }

// bytes is the value, for the one place that sends it.
func (s Secret) bytes() []byte {
	if s.held == nil {
		return nil
	}
	return *s.held
}

const secretText = "<secret>"

// Format covers every verb of package fmt.
func (Secret) Format(f fmt.State, _ rune) { f.Write([]byte(secretText)) }

func (Secret) String() string               { return secretText }
func (Secret) GoString() string             { return secretText }
func (Secret) MarshalText() ([]byte, error) { return []byte(secretText), nil }

// Errors about the identity of a device. All of them stop before a secret is sent.
var (
	// ErrNotApproved: nobody has approved the identity yet, and the way needs a login.
	ErrNotApproved = errors.New("nobody has approved the identity of this device")
	// ErrChanged: it shows another identity than the approved one.
	ErrChanged = errors.New("the device shows another identity than the approved one")
	// ErrRefused: the device did not accept the login. It is not tried again in this scan.
	ErrRefused = errors.New("the device refused the login")
)

// IdentityError is ErrNotApproved or ErrChanged with what the device showed, so that a
// person can compare it and approve it.
type IdentityError struct {
	Kind  error  // ErrNotApproved or ErrChanged
	What  string // "certificate key", "engine id" or "host key"
	Shown string // in the form that Access takes
}

func (e *IdentityError) Unwrap() error { return e.Kind }

func (e *IdentityError) Error() string {
	if e.Kind == ErrChanged {
		return fmt.Sprintf("%v: its %s is now %s. Either somebody renewed it, or something else answers. Nothing was asked, and no secret was sent", e.Kind, e.What, e.Shown)
	}
	return fmt.Sprintf("%v: its %s is %s. Compare it on the device itself, approve it, and scan again. No secret was sent", e.Kind, e.What, e.Shown)
}

// The three identities that a person can approve.
const (
	whatKey     = "certificate key"
	whatEngine  = "engine id"
	whatHostKey = "host key"
)

// KeyPin writes the public key of a certificate as Access.Keys has it.
func KeyPin(c *x509.Certificate) string {
	sum := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	return "sha256/" + base64.StdEncoding.EncodeToString(sum[:])
}

// checkPin checks the form of an approved key.
func checkPin(pin string) error {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(pin, "sha256/"))
	if !strings.HasPrefix(pin, "sha256/") || err != nil || len(raw) != sha256.Size {
		return errors.New(`want "sha256/" and the base64 text of a SHA-256 digest`)
	}
	return nil
}

func checkHostKey(print string) error {
	raw, err := base64.RawStdEncoding.DecodeString(strings.TrimPrefix(print, "SHA256:"))
	if !strings.HasPrefix(print, "SHA256:") || err != nil || len(raw) != sha256.Size {
		return errors.New(`want the text of "ssh-keygen -l", which begins with "SHA256:"`)
	}
	return nil
}

// parseEngine reads an engine id: 5 to 32 bytes in hexadecimal, with or without colons
// (RFC 3411 section 5, SnmpEngineID).
func parseEngine(text string) ([]byte, error) {
	raw, err := hex.DecodeString(strings.TrimPrefix(strings.NewReplacer(":", "", " ", "").Replace(text), "0x"))
	if err != nil || len(raw) < 5 || len(raw) > 32 {
		return nil, errors.New("want 5 to 32 bytes in hexadecimal")
	}
	return raw, nil
}

// target is the address of a device.
type target struct {
	user, host, port string
}

func (t target) hostPort() string { return net.JoinHostPort(t.host, t.port) }

// id names the device in a report. It holds no user name.
func (t target) id(usual string) string {
	if t.port == usual {
		return t.host
	}
	return t.hostPort()
}

// parseTarget reads "<scheme>://[user@]host[:port]" and nothing else. The error never
// repeats the target: somebody may have typed a password into it.
func parseTarget(text, scheme string, withUser bool, usual string) (target, error) {
	bad := func(why string) (target, error) {
		form := scheme + "://host[:port]"
		if withUser {
			form = scheme + "://user@host[:port]"
		}
		return target{}, fmt.Errorf("a target of the form %s is expected: %s", form, why)
	}
	u, err := url.Parse(text)
	if err != nil {
		return bad("this is no address")
	}
	if u.Scheme != scheme {
		return bad("it begins with something else")
	}
	if u.User != nil {
		if _, has := u.User.Password(); has {
			return bad("a password does not belong in it. It comes from a file")
		}
	}
	user := u.User.Username()
	switch {
	case withUser && user == "":
		return bad("the user name is missing")
	case !withUser && user != "":
		return bad("this way needs no login, so a user name does not belong in it")
	case len(user) > 64:
		return bad("the user name is too long")
	}
	for i := range len(user) {
		if user[i] <= ' ' || user[i] > '~' || user[i] == ':' {
			return bad("the user name has a character that is not allowed")
		}
	}
	if u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.Fragment != "" {
		return bad("something stands behind the host")
	}
	host := u.Hostname()
	if host == "" || len(host) > 253 {
		return bad("the host is missing")
	}
	for i := range len(host) {
		c := host[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte(".-_:%", c) >= 0) {
			return bad("the host has a character that is not allowed")
		}
	}
	port := u.Port()
	if port == "" {
		port = usual
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return bad("the port is no number from 1 to 65535")
	}
	return target{user: user, host: host, port: port}, nil
}

// connectTime is how long a connection may take.
const connectTime = 10 * time.Second

// dial opens the one connection of a scan of a device.
func (o Options) dial(ctx context.Context, network, address string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, connectTime)
	defer cancel()
	dial := o.Dial
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	conn, err := dial(ctx, network, address)
	if err == nil && conn == nil {
		return nil, errors.New("the dial function returned no connection")
	}
	return conn, err
}

// access asks what a person has allowed for a target.
func (o Options) access(target string) (Access, error) {
	if o.Access == nil {
		return Access{}, nil
	}
	return o.Access(target)
}

// clean makes one short line of visible characters out of text of a device, for an error
// text. A device can send control characters, and they must not reach a terminal.
func clean(s string, most int) string {
	s = strings.Map(func(r rune) rune {
		if r == utf8.RuneError || !unicode.IsPrint(r) {
			return ' '
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > most {
		s = string(r[:most]) + "..."
	}
	return s
}
