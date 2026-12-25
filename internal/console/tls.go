package console

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"provaset/internal/brand"
)

// How long a self-signed certificate is valid, and how long before the end a
// start makes a new one. Browsers refuse server certificates that are valid
// for much longer than a year.
const (
	certValidity = 397 * 24 * time.Hour
	certRenew    = 30 * 24 * time.Hour
)

// certificate loads the certificate that the configuration names, or the
// self-signed one of the data directory, which it makes when there is none,
// when it runs out or when it does not cover the names of the console.
func certificate(cfg *Config, now time.Time) (cert tls.Certificate, selfSigned bool, err error) {
	if cfg.Server.CertFile != "" {
		cert, err = tls.LoadX509KeyPair(cfg.Server.CertFile, cfg.Server.KeyFile)
		return cert, false, err
	}
	dir := filepath.Join(cfg.DataDir, "tls")
	certFile, keyFile := selfSignedFile(cfg), filepath.Join(dir, "self-signed.key")
	names := []string{cfg.Server.PublicURL.Hostname()}
	for _, a := range cfg.Server.Aliases {
		if h, _, err := net.SplitHostPort(a); err == nil {
			a = h
		}
		names = append(names, strings.ToLower(strings.Trim(a, "[]")))
	}
	cert, err = tls.LoadX509KeyPair(certFile, keyFile)
	switch {
	case err == nil && usable(cert.Leaf, names, now):
		return cert, true, nil
	case err != nil && !errors.Is(err, fs.ErrNotExist):
		return cert, true, fmt.Errorf("%w. Delete %s to get a new certificate", err, dir)
	}
	certPEM, keyPEM, err := selfSign(names, now)
	if err != nil {
		return cert, true, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return cert, true, err
	}
	// The key first: a certificate without its key is not usable, and the
	// next start then makes both again.
	for _, f := range []struct {
		name string
		data []byte
	}{{keyFile, keyPEM}, {certFile, certPEM}} {
		if err := replaceFile(f.name, f.data); err != nil {
			return cert, true, err
		}
	}
	cert, err = tls.X509KeyPair(certPEM, keyPEM)
	return cert, true, err
}

func selfSignedFile(cfg *Config) string { return filepath.Join(cfg.DataDir, "tls", "self-signed.crt") }

func usable(leaf *x509.Certificate, names []string, now time.Time) bool {
	if leaf == nil || now.Before(leaf.NotBefore) || now.After(leaf.NotAfter.Add(-certRenew)) {
		return false
	}
	for _, n := range names {
		if leaf.VerifyHostname(n) != nil {
			return false
		}
	}
	return true
}

func selfSign(names []string, now time.Time) (certPEM, keyPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, nil, err
	}
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: names[0], Organization: []string{brand.Name + " (self-signed)"}},
		NotBefore:    now.Add(-time.Hour), NotAfter: now.Add(certValidity),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true, // no CA: it can vouch for nothing but itself
	}
	for _, n := range names {
		if ip := net.ParseIP(n); ip != nil {
			template.IPAddresses = append(template.IPAddresses, ip)
		} else {
			template.DNSNames = append(template.DNSNames, n)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), nil
}

// fingerprint is the SHA-256 digest of a certificate in the form that
// browsers show.
func fingerprint(cert tls.Certificate) string {
	sum := sha256.Sum256(cert.Certificate[0])
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(parts, ":")
}

// replaceFile writes a file that only its owner can read, in one step.
func replaceFile(name string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(name), ".new-*") // mode 0600
	if err != nil {
		return err
	}
	_, err = tmp.Write(data)
	err = errors.Join(err, tmp.Sync(), tmp.Close())
	if err == nil {
		err = os.Rename(tmp.Name(), name)
	}
	if err != nil {
		os.Remove(tmp.Name())
	}
	return err
}
