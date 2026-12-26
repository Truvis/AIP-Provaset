package device

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"provaset/internal/model"
)

// Limits of one device that is asked over HTTPS.
const (
	webTime  = 30 * time.Second // for one question, from the first byte to the last one
	webBytes = 1 << 20          // for one answer
	webConns = 3                // some devices close the connection after each answer
)

// question is one entry of the closed table of a system: what is sent is a constant. Only
// the host, the login and a token that the device gave for it are put in.
type question struct {
	method string // GET, or a POST that the maker defines as a read or as the login
	path   string
	body   string
	kind   string            // Content-Type of the body
	header map[string]string // constant headers
}

// web is the connection to one device over HTTPS.
//
// The certificate is looked at in the handshake, before a single byte of a question is
// sent: with an approved identity another one ends the scan, and without one approved is
// false and the caller decides whether its way needs a login.
type web struct {
	to       target
	access   Access
	options  Options
	client   *http.Client
	approved bool
	pin      string // of the certificate that was shown
	conns    int
}

func openWeb(to target, a Access, o Options) *web {
	w := &web{to: to, access: a, options: o}
	transport := &http.Transport{
		// Proxy stays nil: a proxy of the environment would see where devices stand.
		DialTLSContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if w.conns++; w.conns > webConns {
				return nil, errors.New("the device closes every connection")
			}
			return w.connect(ctx)
		},
		MaxConnsPerHost: 1, MaxIdleConnsPerHost: 1, IdleConnTimeout: webTime,
		DisableCompression: true, MaxResponseHeaderBytes: 64 << 10,
	}
	w.client = &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return w
}

func (w *web) close() { w.client.CloseIdleConnections() }

// connect opens the connection and looks at the certificate.
func (w *web) connect(ctx context.Context) (net.Conn, error) {
	raw, err := w.options.dial(ctx, "tcp", w.to.hostPort())
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, connectTime)
	defer cancel()
	conn := tls.Client(raw, &tls.Config{
		ServerName: w.to.host, MinVersion: tls.VersionTLS12,
		// The certificate is checked below: these devices sign theirs themselves, and what
		// counts is that a person approved it.
		InsecureSkipVerify: true, //nolint:gosec // see identify
	})
	if err := conn.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, fmt.Errorf("the encrypted connection failed: %w", err)
	}
	chain := conn.ConnectionState().PeerCertificates
	if len(chain) == 0 {
		conn.Close()
		return nil, errors.New("the device showed no certificate")
	}
	w.pin = KeyPin(chain[0])
	if w.approved, err = identify(chain, w.to.host, w.access); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

// identify compares the certificate with what a person approved. Nothing approved is no
// error. The chain is only used for the second form, "issued by this authority".
func identify(chain []*x509.Certificate, host string, a Access) (approved bool, err error) {
	if !a.certified() {
		return false, nil
	}
	if slices.Contains(a.Keys, KeyPin(chain[0])) {
		return true, nil
	}
	if a.Authority != nil {
		between := x509.NewCertPool()
		for _, c := range chain[1:] {
			between.AddCert(c)
		}
		if _, err := chain[0].Verify(x509.VerifyOptions{DNSName: host, Roots: a.Authority, Intermediates: between}); err == nil {
			return true, nil
		}
	}
	return false, &IdentityError{ErrChanged, whatKey, KeyPin(chain[0])}
}

// answer is what came back.
type answer struct {
	status int
	header http.Header
	body   []byte
}

// credential puts a login into a question.
type credential func(*http.Request)

// password is the login of the target with its stored password.
func (w *web) password() (credential, error) {
	if w.access.Password.Empty() {
		return nil, errors.New("no password is stored for this device")
	}
	return func(r *http.Request) { r.SetBasicAuth(w.to.user, string(w.access.Password.bytes())) }, nil
}

// needApproval is for the ways that log in. Without an approved certificate it looks at
// the one that the device shows and says it, and nothing is asked.
func (w *web) needApproval(ctx context.Context) error {
	if w.access.certified() {
		return nil
	}
	conn, err := w.connect(ctx)
	if err != nil {
		return webError(ctx, err)
	}
	conn.Close()
	return &IdentityError{ErrNotApproved, whatKey, w.pin}
}

// ask puts one question. A login is refused when no person has approved the certificate.
// With an approval the connection is opened and compared before anything is written.
func (w *web) ask(ctx context.Context, q question, login credential) (*answer, error) {
	if login != nil && !w.access.certified() {
		return nil, ErrNotApproved
	}
	ctx, cancel := context.WithTimeout(ctx, webTime)
	defer cancel()
	var body io.Reader // nil and not an empty reader for a GET
	if q.body != "" {
		body = strings.NewReader(q.body)
	}
	req, err := http.NewRequestWithContext(ctx, q.method, "https://"+w.to.hostPort()+q.path, body)
	if err != nil {
		return nil, errors.New("the question cannot be built")
	}
	req.Header.Set("User-Agent", "provaset/"+model.EngineVersion)
	if q.kind != "" {
		req.Header.Set("Content-Type", q.kind)
	}
	for name, value := range q.header {
		req.Header.Set(name, value)
	}
	if login != nil {
		login(req)
	}
	res, err := w.client.Do(req)
	if err != nil {
		return nil, webError(ctx, err)
	}
	defer res.Body.Close()
	text, err := io.ReadAll(io.LimitReader(res.Body, webBytes+1))
	switch {
	case ctx.Err() != nil:
		return nil, webError(ctx, ctx.Err())
	case err != nil:
		return nil, errors.New("the answer broke off")
	case len(text) > webBytes:
		return nil, fmt.Errorf("the answer is longer than %d bytes", webBytes)
	}
	return &answer{status: res.StatusCode, header: res.Header, body: bytes.TrimSpace(text)}, nil
}

// webError makes a sentence of an error of package http. That one names the address, which
// holds no secret, but says it for programmers.
func webError(ctx context.Context, err error) error {
	var who *IdentityError
	switch {
	case errors.As(err, &who):
		return who
	case errors.Is(ctx.Err(), context.Canceled):
		return ctx.Err()
	case ctx.Err() != nil:
		return fmt.Errorf("the device did not answer in %s: %w", webTime, ctx.Err())
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return fmt.Errorf("the device did not answer in time: %w", ne)
	}
	return errors.New(clean(err.Error(), 300))
}
