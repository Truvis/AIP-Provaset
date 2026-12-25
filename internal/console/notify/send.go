package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"net/url"
	"strconv"
	"strings"
	"time"

	"provaset/internal/brand"
	"provaset/internal/console/core"
)

const (
	testTimeout = 45 * time.Second
	hookTimeout = 30 * time.Second
	mailTimeout = 3 * time.Minute // with an attachment
	// maxAnswer is how much one server may send in one connection.
	maxAnswer = 1 << 20
	// patience is how long a mail waits for addresses that the server refuses
	// for the moment. After that the others get it without them.
	patience = time.Hour
)

// The headers of a webhook. The signature covers the time, so that a message
// that somebody recorded cannot be sent again later.
const (
	headerTime      = "Provaset-Timestamp"
	headerSignature = "Provaset-Signature"
)

// outcome is what came of a message that was accepted.
type outcome struct {
	answer string
	// problem is set when a mail arrived, but not for every address.
	problem string
}

// unreachable is a failure that every message to the same destination would
// meet: no connection, no certificate, no login.
type unreachable struct{ error }

func (e unreachable) Unwrap() error { return e.error }

// send delivers one message about one or more deliveries. final says that
// addresses that the server refuses for the moment are left out.
func (s *Service) send(ctx context.Context, d core.Destination, list []core.Delivery, final bool) (outcome, error) {
	var secret []byte
	if d.HasSecret {
		sealed, err := get(ctx, s, func(r core.Reader) (core.Sealed, error) { return r.DestinationSecret(ctx, d.ID) })
		if err != nil {
			return outcome{}, unreachable{err}
		}
		if secret, err = s.vault.Open(ctx, core.DestinationSecretRef(d.ID), sealed); err != nil {
			return outcome{}, unreachable{err}
		}
		defer clear(secret)
	}
	if d.Kind == core.DestinationWebhook {
		ctx, cancel := context.WithTimeout(ctx, hookTimeout)
		defer cancel()
		return s.post(ctx, d, list, secret)
	}
	m := s.compose(d, list)
	if len(list) == 1 {
		if err := s.attach(ctx, d, list[0].Notice, m); err != nil {
			return outcome{}, err
		}
	}
	ctx, cancel := context.WithTimeout(ctx, mailTimeout)
	defer cancel()
	return s.mail(ctx, d, m, list[0].ID, string(secret), final)
}

func (s *Service) tlsConfig(host string) *tls.Config {
	return &tls.Config{ServerName: host, RootCAs: s.roots, MinVersion: tls.VersionTLS12}
}

// post sends a webhook. A redirect is a failure: the signature is for one
// receiver.
func (s *Service) post(ctx context.Context, d core.Destination, list []core.Delivery, key []byte) (outcome, error) {
	if len(key) == 0 {
		return outcome{}, unreachable{errors.New("no secret is stored for this webhook")}
	}
	now := s.now().UTC().Truncate(time.Second)
	body, err := s.payload(d, list, now)
	if err != nil {
		return outcome{}, err
	}
	u, err := url.Parse(d.Address)
	if err != nil || u.Scheme != "https" {
		return outcome{}, unreachable{errors.New("the address does not begin with https://")}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return outcome{}, err
	}
	stamp := strconv.FormatInt(now.Unix(), 10)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", brand.Name)
	req.Header.Set(headerTime, stamp)
	req.Header.Set(headerSignature, sign(key, stamp, body))
	transport := &http.Transport{ // Proxy stays empty: the address was checked, not one of a proxy
		DialContext: s.dialer.DialContext, TLSClientConfig: s.tlsConfig(u.Hostname()), TLSHandshakeTimeout: 15 * time.Second,
		DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 64 << 10,
	}
	defer transport.CloseIdleConnections()
	client := http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		// The text of the error would repeat the address, which can hold a
		// secret of the receiver.
		if e := (*url.Error)(nil); errors.As(err, &e) {
			err = e.Err
		}
		return outcome{}, unreachable{err}
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	answer := strings.TrimSpace(fmt.Sprintf("%d %s", resp.StatusCode, http.StatusText(resp.StatusCode)))
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return outcome{answer: answer}, nil
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		return outcome{}, fmt.Errorf("%s. %s follows no redirect. Write the final address", answer, brand.Name)
	}
	return outcome{}, errors.New(answer)
}

// sign computes the value of the signature header.
func sign(key []byte, stamp string, body []byte) string {
	mac := hmac.New(sha256.New, key)
	io.WriteString(mac, stamp+".")
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// limited ends a connection whose other side talks without end.
type limited struct {
	net.Conn
	left int
}

func (c *limited) Read(p []byte) (int, error) {
	if c.left <= 0 {
		return 0, errors.New("the server sent too much")
	}
	n, err := c.Conn.Read(p[:min(len(p), c.left)])
	c.left -= n
	return n, err
}

// mail sends one message over SMTP. Without TLS nothing is sent, not even the
// name of the console.
func (s *Service) mail(ctx context.Context, d core.Destination, m *message, id, password string, final bool) (outcome, error) {
	host, _, err := net.SplitHostPort(d.Address)
	if err != nil {
		return outcome{}, unreachable{err}
	}
	raw, err := s.dialer.DialContext(ctx, "tcp", d.Address)
	if err != nil {
		return outcome{}, unreachable{err}
	}
	defer raw.Close()
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	defer stop()
	if end, ok := ctx.Deadline(); ok {
		raw.SetDeadline(end)
	}
	fail := func(err error) (outcome, error) {
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		return outcome{}, unreachable{err}
	}
	var conn net.Conn = &limited{raw, maxAnswer}
	if d.ImplicitTLS {
		secure := tls.Client(conn, s.tlsConfig(host))
		if err := secure.HandshakeContext(ctx); err != nil {
			return fail(err)
		}
		conn = secure
	}
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		return fail(err)
	}
	defer c.Close()
	if err := c.Hello(s.helloName()); err != nil {
		return fail(err)
	}
	if !d.ImplicitTLS {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return fail(errors.New("the server does not offer STARTTLS, and " + brand.Name + " sends nothing without TLS"))
		}
		if err := c.StartTLS(s.tlsConfig(host)); err != nil {
			return fail(err)
		}
	}
	if d.Username != "" {
		auth, err := chooseAuth(c, d.Username, password, host)
		if err != nil {
			return fail(err)
		}
		if err := c.Auth(auth); err != nil {
			return fail(fmt.Errorf("the login failed: %w", answered(err)))
		}
	}
	from, err := mail.ParseAddress(d.From)
	if err != nil {
		return fail(err)
	}
	if err := c.Mail(from.Address); err != nil {
		return fail(fmt.Errorf("the server refused the sender %s: %w", from.Address, answered(err)))
	}
	accepted, later := 0, false
	var refused []error
	for _, to := range d.Recipients {
		err := c.Rcpt(to)
		if err == nil {
			accepted++
			continue
		}
		answer := (*textproto.Error)(nil)
		if !errors.As(err, &answer) {
			return fail(err)
		}
		later = later || answer.Code < 500
		refused = append(refused, fmt.Errorf("the server refused the address %s: %w", to, answered(err)))
	}
	if accepted == 0 || later && !final {
		c.Reset()
		c.Quit()
		return outcome{}, errors.Join(refused...)
	}
	w, err := c.Data()
	if err != nil {
		return outcome{}, answered(err)
	}
	if err := m.mail(w, d, id, s.now()); err != nil {
		return fail(err) // the connection ends without the last dot, so nothing was sent
	}
	if err := w.Close(); err != nil {
		return outcome{}, answered(err)
	}
	c.Quit()
	out := outcome{answer: "Accepted by the mail server"}
	if len(refused) > 0 {
		out.problem = reason(errors.Join(refused...))
	}
	return out, nil
}

// answered writes the answer of a mail server as it came, without quotes.
func answered(err error) error {
	if e := (*textproto.Error)(nil); errors.As(err, &e) {
		return fmt.Errorf("%d %s", e.Code, e.Msg)
	}
	return err
}

// helloName is the name with which the console greets a mail server.
func (s *Service) helloName() string {
	host := s.public.Hostname()
	if ip := net.ParseIP(host); ip != nil {
		if ip.To4() == nil {
			return "[IPv6:" + host + "]"
		}
		return "[" + host + "]"
	}
	if host == "" {
		return "localhost"
	}
	return host
}

// chooseAuth picks a way to log in that the server knows. Both send the
// password as it is, inside of TLS.
func chooseAuth(c *smtp.Client, user, password, host string) (smtp.Auth, error) {
	_, offered := c.Extension("AUTH")
	ways := strings.Fields(strings.ToUpper(offered))
	for _, w := range ways {
		if w == "PLAIN" {
			return smtp.PlainAuth("", user, password, host), nil
		}
	}
	for _, w := range ways {
		if w == "LOGIN" {
			return &loginAuth{user: user, password: password}, nil
		}
	}
	return nil, errors.New("the server offers neither PLAIN nor LOGIN to log in")
}

// loginAuth is the old LOGIN method, which some servers offer alone.
type loginAuth struct {
	user, password string
	step           int
}

func (a *loginAuth) Start(server *smtp.ServerInfo) (string, []byte, error) {
	if !server.TLS {
		return "", nil, errors.New("the connection is not encrypted")
	}
	return "LOGIN", nil, nil
}

func (a *loginAuth) Next(_ []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	a.step++
	switch a.step {
	case 1:
		return []byte(a.user), nil
	case 2:
		return []byte(a.password), nil
	}
	return nil, errors.New("the server asks for more than a name and a password")
}

// reason is the text of an error for the page of a destination. Words of the
// other side are cleaned and cut.
func reason(err error) string {
	var unknown x509.UnknownAuthorityError
	var name x509.HostnameError
	var invalid x509.CertificateInvalidError
	switch {
	case errors.Is(err, context.DeadlineExceeded), isTimeout(err):
		return "The server did not answer in time."
	case errors.As(err, &unknown):
		return "The certificate of the server is signed by nobody whom this console trusts."
	case errors.As(err, &name):
		return "The certificate of the server is for another name."
	case errors.As(err, &invalid) && invalid.Reason == x509.Expired:
		return "The certificate of the server has expired."
	}
	if e := (*core.Error)(nil); errors.As(err, &e) && e.Code != core.CodeInternal {
		return core.Visible(e.Message, 300)
	}
	text := core.Visible(err.Error(), 300)
	if text == "" {
		return "The message was not delivered."
	}
	return strings.ToUpper(text[:1]) + text[1:]
}

func isTimeout(err error) bool {
	var t net.Error
	return errors.As(err, &t) && t.Timeout()
}
