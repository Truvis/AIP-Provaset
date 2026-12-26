package greet

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Agent is the honest name in every request, so that a customer can allow it.
const Agent = "provaset"

// webRequest is the one request that a web server gets.
func webRequest(to netip.AddrPort) []byte {
	return []byte("GET / HTTP/1.1\r\nHost: " + hostHeader(to) + "\r\nUser-Agent: " + Agent + "\r\nAccept: */*\r\nConnection: close\r\n\r\n")
}

func hostHeader(to netip.AddrPort) string {
	if to.Port() == 80 || to.Port() == 443 {
		if to.Addr().Is6() {
			return "[" + to.Addr().WithZone("").String() + "]"
		}
		return to.Addr().String()
	}
	return netip.AddrPortFrom(to.Addr().WithZone(""), to.Port()).String()
}

// exchange sends a request and reads until the other side ends, the answer is
// whole or the limit is reached.
func exchange(conn io.ReadWriter, request []byte) ([]byte, error) {
	if _, err := conn.Write(request); err != nil {
		return nil, err
	}
	var got bytes.Buffer
	in := bufio.NewReader(io.TeeReader(io.LimitReader(conn, MaxBytes), &got))
	resp, err := http.ReadResponse(in, nil)
	if err != nil {
		return got.Bytes(), err
	}
	defer resp.Body.Close()
	// The title stands at the start. More than the limit is never read.
	if _, err = io.Copy(io.Discard, resp.Body); errors.Is(err, io.ErrUnexpectedEOF) {
		err = nil
	}
	return got.Bytes(), err
}

// overTLS opens TLS, keeps the certificate as it is and asks through it. The
// certificate is a fact to report and not a proof, so nothing checks it here.
// No secret ever goes through such a connection.
func overTLS(ctx context.Context, conn net.Conn, request []byte) (Raw, error) {
	c := tls.Client(conn, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10, CipherSuites: everySuite()})
	if err := c.HandshakeContext(ctx); err != nil {
		return Raw{}, err
	}
	var raw Raw
	state := c.ConnectionState()
	raw.TLSVersion = strings.TrimPrefix(tls.VersionName(state.Version), "TLS ")
	if len(state.PeerCertificates) > 0 {
		raw.Certificate = state.PeerCertificates[0].Raw
	}
	var err error
	if request != nil {
		raw.Bytes, err = exchange(c, request)
	}
	c.CloseWrite() // says goodbye inside of TLS, the caller closes
	return raw, err
}

// everySuite is all that the library has: an old device offers old ones only,
// and nothing secret is sent.
func everySuite() []uint16 {
	var out []uint16
	for _, s := range slices.Concat(tls.CipherSuites(), tls.InsecureCipherSuites()) {
		out = append(out, s.ID)
	}
	return out
}

var (
	titleTag     = regexp.MustCompile(`(?is)<title[^>]{0,200}>([^<]{0,600})`)
	generatorTag = regexp.MustCompile(`(?is)<meta\s[^>]{0,200}name=["']?generator["']?[^>]{0,200}content=["']([^"'<>]{1,200})["']`)
	realmPart    = regexp.MustCompile(`(?i)\brealm="([^"]{1,200})"`)
)

var entities = strings.NewReplacer("&amp;", "&", "&lt;", "<", "&gt;", ">", "&quot;", `"`, "&#39;", "'", "&nbsp;", " ", "&reg;", "(R)", "&#174;", "(R)", "&trade;", "(TM)")

func decodeWeb(b []byte) map[string]string {
	resp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(b)), nil)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, MaxBytes))
	out := map[string]string{
		"status":     strconv.Itoa(resp.StatusCode),
		"server":     resp.Header.Get("Server"),
		"powered_by": resp.Header.Get("X-Powered-By"),
		"generator":  resp.Header.Get("X-Generator"),
		"jenkins":    resp.Header.Get("X-Jenkins"),
	}
	if m := titleTag.FindSubmatch(body); m != nil {
		out["title"] = entities.Replace(string(m[1]))
	}
	if m := generatorTag.FindSubmatch(body); m != nil && out["generator"] == "" {
		out["generator"] = entities.Replace(string(m[1]))
	}
	if m := realmPart.FindStringSubmatch(strings.Join(resp.Header.Values("Www-Authenticate"), ", ")); m != nil {
		out["realm"] = m[1]
	}
	var cookies []string // names only: a value can open something
	for _, c := range resp.Cookies() {
		cookies = append(cookies, c.Name)
	}
	slices.Sort(cookies)
	out["cookies"] = strings.Join(slices.Compact(cookies), " ")
	return out
}

func decodeCertificate(raw Raw) map[string]string {
	out := map[string]string{"version": raw.TLSVersion}
	if len(raw.Certificate) == 0 || len(raw.Certificate) > MaxBytes {
		return out
	}
	c, err := x509.ParseCertificate(raw.Certificate)
	if err != nil {
		return out // small devices make strange ones
	}
	key := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	names := c.DNSNames
	for _, ip := range c.IPAddresses {
		names = append(names, ip.String())
	}
	if len(names) > 10 {
		names = append(names[:10:10], strconv.Itoa(len(names)-10)+" more")
	}
	out["subject"], out["organisation"], out["issuer"] = c.Subject.CommonName, strings.Join(c.Subject.Organization, ", "), c.Issuer.CommonName
	if out["issuer"] == "" {
		out["issuer"] = strings.Join(c.Issuer.Organization, ", ")
	}
	out["names"] = strings.Join(names, " ")
	out["not_before"], out["not_after"] = c.NotBefore.UTC().Format(time.DateOnly), c.NotAfter.UTC().Format(time.DateOnly)
	out["key_sha256"] = hex.EncodeToString(key[:])
	if bytes.Equal(c.RawSubject, c.RawIssuer) {
		out["self_signed"] = "yes"
	}
	return out
}
