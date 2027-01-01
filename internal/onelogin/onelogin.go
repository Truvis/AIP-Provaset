// Package onelogin keeps the promise that a scan logs in once. A server can answer a right
// signature with "partial success, go on with the same method", and package ssh then signs again
// and again: it stops after 64 times (maxAuthClientTried in client_auth.go of golang.org/x/crypto).
// The signers here sign one time for a connection.
package onelogin

import (
	"errors"
	"io"
	"sync/atomic"

	"golang.org/x/crypto/ssh"
)

// ErrTwice is the answer to the second request for a signature.
var ErrTwice = errors.New("the login was sent once, and the other side wants another one")

// Once counts the signatures of one connection.
type Once struct{ used atomic.Bool }

// Sent reports whether a login was sent.
func (o *Once) Sent() bool { return o.used.Load() }

// Signers wraps the signers of one connection. All of them together sign once.
func (o *Once) Signers(list ...ssh.Signer) []ssh.Signer {
	out := make([]ssh.Signer, len(list))
	for i, s := range list {
		switch s := s.(type) {
		case ssh.MultiAlgorithmSigner:
			out[i] = &multi{algorithm{plain{s, o}, s}, s}
		case ssh.AlgorithmSigner:
			out[i] = &algorithm{plain{s, o}, s}
		default:
			out[i] = &plain{s, o}
		}
	}
	return out
}

type plain struct {
	ssh.Signer
	once *Once
}

func (p *plain) Sign(rand io.Reader, data []byte) (*ssh.Signature, error) {
	if p.once.used.Swap(true) {
		return nil, ErrTwice
	}
	return p.Signer.Sign(rand, data)
}

type algorithm struct {
	plain
	with ssh.AlgorithmSigner
}

func (a *algorithm) SignWithAlgorithm(rand io.Reader, data []byte, name string) (*ssh.Signature, error) {
	if a.once.used.Swap(true) {
		return nil, ErrTwice
	}
	return a.with.SignWithAlgorithm(rand, data, name)
}

type multi struct {
	algorithm
	all ssh.MultiAlgorithmSigner
}

func (m *multi) Algorithms() []string { return m.all.Algorithms() }
