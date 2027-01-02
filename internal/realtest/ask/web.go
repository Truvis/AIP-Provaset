package ask

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"provaset/internal/model"
	"provaset/internal/realtest"
)

var tlsVersions = map[string]uint16{"1.0": tls.VersionTLS10, "1.1": tls.VersionTLS11, "1.2": tls.VersionTLS12, "1.3": tls.VersionTLS13}

// tlsConfig is for a hello that trusts nothing to the other side, so the certificate is not
// looked at. Old versions come with the ciphers that they had.
func tlsConfig(s realtest.Step, spot Spot) *tls.Config {
	c := &tls.Config{InsecureSkipVerify: true, NextProtos: s.ALPN, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS13}
	if net.ParseIP(spot.Host) == nil {
		c.ServerName = spot.Host
	}
	if len(s.Versions) > 0 {
		c.MinVersion, c.MaxVersion = tlsVersions[slices.Min(s.Versions)], tlsVersions[slices.Max(s.Versions)]
	}
	if c.MinVersion < tls.VersionTLS12 {
		for _, x := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
			c.CipherSuites = append(c.CipherSuites, x.ID)
		}
	}
	return c
}

// alerts are the words with which a TLS server ends a hello. The library has them as text.
var alerts = []struct{ text, word string }{
	{"remote error: tls: protocol version not supported", "protocol-version"},
	{"remote error: tls: no application protocol", "no-application-protocol"},
	{"remote error: tls: handshake failure", "handshake-failure"},
	{"remote error: tls: insufficient security level", "handshake-failure"},
	{"remote error: tls: ", "other"},
}

func tlsHello(ctx context.Context, conn net.Conn, s realtest.Step, spot Spot) realtest.Answer {
	c := tls.Client(conn, tlsConfig(s, spot))
	if err := c.HandshakeContext(ctx); err != nil {
		for _, a := range alerts {
			if strings.Contains(err.Error(), a.text) {
				return answered(map[string][]string{"alert": {a.word}})
			}
		}
		var record tls.RecordHeaderError
		if errors.As(err, &record) {
			return unclear("the server does not speak TLS here")
		}
		return failed(err)
	}
	state := c.ConnectionState()
	_ = c.CloseWrite() // says that it is over, as every client does
	f := map[string][]string{"alert": {"none"}, "cipher": {tls.CipherSuiteName(state.CipherSuite)}, "alpn": {state.NegotiatedProtocol}}
	for name, v := range tlsVersions {
		if v == state.Version {
			f["version"] = []string{name}
		}
	}
	if state.NegotiatedProtocol == "" {
		f["alpn"] = []string{"none"}
	}
	return answered(f)
}

// web sends one request without a body and keeps a few words of the head of the answer.
func web(ctx context.Context, conn net.Conn, s realtest.Step, spot Spot) realtest.Answer {
	scheme := "http"
	if spot.TLS {
		scheme = "https"
	}
	host := spot.Host
	if host == "" {
		host = spot.Address
	} else if _, port, err := net.SplitHostPort(spot.Address); err == nil && port != map[bool]string{true: "443", false: "80"}[spot.TLS] {
		host = net.JoinHostPort(strings.Trim(host, "[]"), port)
	}
	u := &url.URL{Scheme: scheme, Host: host, Path: s.Path}
	if s.Path == "*" {
		u.Path, u.Opaque = "", "*"
	}
	used := false
	tr := &http.Transport{
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			if used {
				return nil, errors.New("one question has one connection")
			}
			used = true
			return keep{conn}, nil
		},
		DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: MaxRead / 2,
		TLSClientConfig: tlsConfig(realtest.Step{}, spot),
	}
	defer tr.CloseIdleConnections()
	req := (&http.Request{Method: s.Method, URL: u, Host: host, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1, Header: http.Header{
		"User-Agent": {"provaset/" + model.EngineVersion}, "Accept": {"*/*"}, "Accept-Encoding": {"identity"}}}).WithContext(ctx)
	if s.Method == "PROPFIND" {
		req.Header.Set("Depth", "0")
	}
	resp, err := tr.RoundTrip(req) // follows no redirect
	if err != nil {
		if isTimeout(err) || ctx.Err() != nil {
			return realtest.Answer{Outcome: realtest.Silent, Why: "nothing was answered in time"}
		}
		return unclear("the server gave no answer of the web")
	}
	defer resp.Body.Close()
	_, _ = io.CopyN(io.Discard, resp.Body, MaxRead/2) // thrown away unread
	allow := listed(resp.Header.Values("Allow"), strings.ToUpper, methodRE)
	return answered(map[string][]string{
		"status": {strconv.Itoa(resp.StatusCode)},
		"allow":  allow,
		// The order tells builds of one server apart: Tomcat up to 8.5.30 and 9.0.2 begins with
		// GET, and lists PUT whatever its settings say.
		"allow_first": slices.Clone(allow[:min(1, len(allow))]),
		"dav":         listed(resp.Header.Values("DAV"), strings.ToLower, davRE),
		"auth":        schemes(resp.Header.Values("WWW-Authenticate")),
		"type":        listed([]string{first(resp.Header.Get("Content-Type"), ";")}, strings.ToLower, typeRE),
	})
}

// keep hands a connection to the library that somebody else closes.
type keep struct{ net.Conn }

func (keep) Close() error { return nil }

var (
	methodRE = regexp.MustCompile(`^[A-Z]{2,20}$`)
	davRE    = regexp.MustCompile(`^[a-z0-9<>:/._-]{1,60}$`)
	typeRE   = regexp.MustCompile(`^[a-z0-9.+-]{1,60}/[a-z0-9.+-]{1,60}$`)
)

// listed cuts a header into its words and keeps those of the right form. "none" says that
// the header is missing, which is an answer too. A header without one good word is none: then
// the field stays away, and no rule can rest on it.
func listed(values []string, form func(string) string, good *regexp.Regexp) []string {
	var out []string
	said := false
	for _, v := range values {
		for w := range strings.SplitSeq(v, ",") {
			if w = form(strings.TrimSpace(w)); w == "" {
				continue
			}
			said = true
			if good.MatchString(w) {
				out = append(out, w)
			}
		}
	}
	if !said {
		return []string{"none"}
	}
	return out
}

var schemeWords = []string{"basic", "digest", "negotiate", "ntlm", "bearer", "kerberos", "hoba", "mutual", "scram-sha-256"}

// schemes names the ways to log in that a server offers, and nothing else of the header:
// the realm can hold a name.
func schemes(values []string) []string {
	if len(values) == 0 {
		return []string{"none"}
	}
	var out []string
	for _, v := range values {
		word := strings.ToLower(first(strings.TrimSpace(v), " "))
		if !slices.Contains(schemeWords, word) {
			word = "other"
		}
		out = append(out, word)
	}
	return out
}

func first(s, sep string) string {
	s, _, _ = strings.Cut(s, sep)
	return s
}
