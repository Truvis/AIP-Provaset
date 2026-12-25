package console

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"
)

// healthTimeout bounds the whole question. /healthz itself gives up after
// two seconds.
const healthTimeout = 5 * time.Second

// Health asks the console that runs with this configuration whether it works:
// GET /healthz on the configured address. It is for the health check of a
// container whose image has no other program. It returns nil when the answer
// is "ok".
//
// It connects to the listener itself, on this machine, and not to public_url,
// which can lead over a proxy. Over TLS it accepts exactly the certificate
// that the configuration names or that the console has made for itself. A
// console that still shows an older one needs a restart, and Health says so.
func Health(ctx context.Context, cfg *Config) error {
	address, err := healthAddress(cfg.Server.Listen)
	if err != nil {
		return err
	}
	scheme := "http"
	transport := &http.Transport{Proxy: nil, DisableKeepAlives: true}
	if !cfg.Server.PlainHTTP() {
		scheme = "https"
		file := cfg.Server.CertFile
		if file == "" {
			file = selfSignedFile(cfg)
		}
		want, err := firstCertificate(file)
		if err != nil {
			return fmt.Errorf("the certificate of the console cannot be read: %w", err)
		}
		transport.TLSClientConfig = &tls.Config{
			MinVersion: tls.VersionTLS12,
			// The name in the certificate is that of public_url and not of this
			// address, and nobody has to vouch for a certificate that is compared
			// byte by byte below.
			InsecureSkipVerify: true,
			VerifyConnection: func(s tls.ConnectionState) error {
				if len(s.PeerCertificates) == 0 || !bytes.Equal(s.PeerCertificates[0].Raw, want) {
					return fmt.Errorf("the console shows another certificate than the one in %s. Restart it when the file was renewed", file)
				}
				return nil
			},
		}
	}
	ctx, cancel := context.WithTimeout(ctx, healthTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://"+address+"/healthz", nil)
	if err != nil {
		return err
	}
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("the console does not answer: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 100))
	if err != nil {
		return fmt.Errorf("the console does not answer: %w", err)
	}
	if text := strings.TrimSpace(string(body)); resp.StatusCode != http.StatusOK || text != "ok" {
		return fmt.Errorf("the console answers with status %d. Its log has the reason", resp.StatusCode)
	}
	return nil
}

// healthAddress is where the listener can be reached from this machine. A
// listener on every address is reached over loopback.
func healthAddress(listen string) (string, error) {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return "", err
	}
	addr, err := netip.ParseAddr(host)
	switch {
	case host == "" || err == nil && addr == netip.IPv4Unspecified():
		host = "127.0.0.1"
	case err == nil && addr.IsUnspecified():
		host = "::1"
	}
	return net.JoinHostPort(host, port), nil
}

func firstCertificate(file string) ([]byte, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	for {
		block, rest := pem.Decode(data)
		if block == nil {
			return nil, errors.New("there is no certificate in " + file)
		}
		if block.Type == "CERTIFICATE" {
			return block.Bytes, nil
		}
		data = rest
	}
}
