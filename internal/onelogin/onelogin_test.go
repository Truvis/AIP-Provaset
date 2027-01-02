package onelogin

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

func signer(t *testing.T, key any) ssh.Signer {
	t.Helper()
	s, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// dial logs in to a server that takes a key. half lets it answer every right signature with
// "partial success, go on with a key". It returns the number of right signatures.
func dial(t *testing.T, good ssh.PublicKey, half bool, auth ssh.AuthMethod) (int32, error) {
	t.Helper()
	_, host, _ := ed25519.GenerateKey(rand.Reader)
	var signed atomic.Int32
	look := func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		if !bytes.Equal(key.Marshal(), good.Marshal()) {
			return nil, errors.New("no")
		}
		return nil, nil
	}
	config := &ssh.ServerConfig{PublicKeyCallback: look, VerifiedPublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey, *ssh.Permissions, string) (*ssh.Permissions, error) {
		if signed.Add(1); half {
			return nil, &ssh.PartialSuccessError{Next: ssh.ServerAuthCallbacks{PublicKeyCallback: look}}
		}
		return nil, nil
	}}
	config.AddHostKey(signer(t, host))
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		if conn, err := l.Accept(); err == nil {
			if c, _, _, err := ssh.NewServerConn(conn, config); err == nil {
				c.Close()
			}
			conn.Close()
		}
	}()
	c, err := ssh.Dial("tcp", l.Addr().String(), &ssh.ClientConfig{User: "u", Auth: []ssh.AuthMethod{auth}, HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second})
	if err == nil {
		c.Close()
	}
	<-done
	return signed.Load(), err
}

func TestOneSignature(t *testing.T) {
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	rs, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ring := agent.NewKeyring()
	for _, k := range []any{other, ed} {
		if err := ring.Add(agent.AddedKey{PrivateKey: k}); err != nil {
			t.Fatal(err)
		}
	}
	held, err := ring.Signers()
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		good ssh.Signer
		list []ssh.Signer
	}{
		"ed25519":                    {signer(t, ed), []ssh.Signer{signer(t, ed)}},
		"RSA":                        {signer(t, rs), []ssh.Signer{signer(t, rs)}},
		"two keys, the second is it": {signer(t, ed), []ssh.Signer{signer(t, other), signer(t, ed)}},
		"an agent":                   {signer(t, ed), held},
	} {
		// Without the limit the client signs until it gives up by itself. This is what the package is for.
		if n, _ := dial(t, c.good.PublicKey(), true, ssh.PublicKeys(c.list...)); n < 5 {
			t.Errorf("%s: package ssh signs only %d times now. Is this package still needed?", name, n)
		}
		once := &Once{}
		n, err := dial(t, c.good.PublicKey(), true, ssh.PublicKeys(once.Signers(c.list...)...))
		if n != 1 || !errors.Is(err, ErrTwice) || !once.Sent() {
			t.Errorf("%s: %d signatures, %v", name, n, err)
		}
		if n, err := dial(t, c.good.PublicKey(), false, ssh.PublicKeys((&Once{}).Signers(c.list...)...)); n != 1 || err != nil {
			t.Errorf("%s, an honest server: %d signatures, %v", name, n, err)
		}
	}
}
