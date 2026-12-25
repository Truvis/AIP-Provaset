package core

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/ssh"
)

const (
	// maxKeyText bounds a private key that somebody pastes. An RSA key with
	// 16384 bits has about 12 KB.
	maxKeyText = 64 << 10
	// minRSABits and maxRSABits bound an imported RSA key. A longer one makes
	// every login slow and nothing safer.
	minRSABits, maxRSABits = 2048, 16384
	// maxKDFRounds bounds the work that opening an encrypted key costs.
	// ssh-keygen uses 16 or 24 rounds.
	maxKDFRounds = 1000
)

// publicLine is an authorized_keys line without options. The comment names
// the key and is made of characters that mean nothing to a shell.
func publicLine(key ssh.PublicKey, name string) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))) + " " + keyComment(name)
}

// keyComment makes "provaset-fleet-2027" of a name. Whatever is no letter, no
// digit and no dot becomes a hyphen.
func keyComment(name string) string {
	var b strings.Builder
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_':
			b.WriteRune(r)
		case !strings.HasSuffix(b.String(), "-"):
			b.WriteByte('-')
		}
	}
	short := strings.Trim(b.String(), "-")
	if len(short) > 60 {
		short = strings.TrimRight(short[:60], "-")
	}
	if short == "" {
		return DefaultSSHUser
	}
	return DefaultSSHUser + "-" + short
}

// generateKey makes an Ed25519 pair. The private half is in the format of
// OpenSSH.
func generateKey(name string) (private []byte, public ssh.PublicKey, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	defer clear(priv)
	if public, err = ssh.NewPublicKey(pub); err != nil {
		return nil, nil, err
	}
	block, err := ssh.MarshalPrivateKey(priv, keyComment(name))
	if err != nil {
		return nil, nil, err
	}
	defer clear(block.Bytes)
	return pem.EncodeToMemory(block), public, nil
}

// readPrivateKey checks a private key that somebody pasted and returns its
// public half. Its errors name the field and never quote the key.
func readPrivateKey(text, passphrase []byte) (ssh.PublicKey, error) {
	bad := func(format string, args ...any) (ssh.PublicKey, error) {
		return nil, Invalidf("private_key", format, args...)
	}
	trimmed := bytes.TrimSpace(text)
	switch {
	case len(trimmed) == 0:
		return bad("Paste the private key, from the line BEGIN to the line END.")
	case len(text) > maxKeyText:
		return bad("This is too long for a private key.")
	case bytes.HasPrefix(trimmed, []byte("PuTTY-User-Key-File")):
		return bad("This is a key in the format of PuTTY. Turn it into the OpenSSH format first: puttygen key.ppk -O private-openssh -o key")
	case bytes.HasPrefix(trimmed, []byte("ssh-")), bytes.HasPrefix(trimmed, []byte("ecdsa-")), bytes.Contains(trimmed, []byte("PUBLIC KEY----")):
		return bad("This is the public half. The private one is in the file without .pub.")
	case bytes.Contains(trimmed, []byte("BEGIN ENCRYPTED PRIVATE KEY")):
		return bad("This is an encrypted key in the PKCS#8 format. Turn it into the OpenSSH format first: ssh-keygen -p -f key")
	}
	block, _ := pem.Decode(trimmed)
	if block == nil {
		return bad("This is no private key in the OpenSSH or PEM format. Paste all of it, from the line BEGIN to the line END.")
	}
	defer clear(block.Bytes)
	if block.Type == "OPENSSH PRIVATE KEY" && kdfRounds(block.Bytes) > maxKDFRounds {
		return bad("Opening this key would take too long every time. Encrypt it again with fewer rounds: ssh-keygen -p -a 24 -f key")
	}
	raw, err := parsePrivateKey(trimmed, passphrase)
	if err != nil {
		return nil, err
	}
	var signer ssh.Signer
	switch k := raw.(type) {
	case *rsa.PrivateKey:
		if n := k.N.BitLen(); n < minRSABits || n > maxRSABits {
			return bad("This RSA key has %d bits. It needs at least %d, and more than %d make every login slow.", n, minRSABits, maxRSABits)
		}
		if k.Validate() != nil {
			return bad("The parts of this RSA key do not fit together.")
		}
		signer, err = ssh.NewSignerFromKey(k)
	case *ecdsa.PrivateKey, ed25519.PrivateKey, *ed25519.PrivateKey:
		signer, err = ssh.NewSignerFromKey(k)
	default:
		return bad("Keys of this kind are not supported. Use Ed25519, ECDSA, or RSA with at least %d bits.", minRSABits)
	}
	if err != nil {
		return bad("Keys of this kind are not supported. Use Ed25519, ECDSA, or RSA with at least %d bits.", minRSABits)
	}
	return signer.PublicKey(), nil
}

// parsePrivateKey is ssh.ParseRawPrivateKey with an error for people.
func parsePrivateKey(text, passphrase []byte) (any, error) {
	raw, err := ssh.ParseRawPrivateKey(text)
	var missing *ssh.PassphraseMissingError
	switch {
	case err == nil && len(passphrase) > 0:
		return nil, Invalidf("passphrase", "This key is not encrypted, so it has no passphrase. Leave the field empty.")
	case err == nil:
		return raw, nil
	case !errors.As(err, &missing):
		return nil, Invalidf("private_key", "This private key cannot be read. Paste all of it, from the line BEGIN to the line END. Supported are Ed25519, ECDSA, and RSA with at least %d bits.", minRSABits)
	case len(passphrase) == 0:
		return nil, Invalidf("passphrase", "This key is encrypted. Enter its passphrase.")
	}
	if raw, err = ssh.ParseRawPrivateKeyWithPassphrase(text, passphrase); err != nil {
		return nil, Invalidf("passphrase", "This passphrase does not open the key.")
	}
	return raw, nil
}

// kdfRounds reads how many rounds a key in the OpenSSH format asks for, 0 for
// a key that is not encrypted. The format is in PROTOCOL.key of OpenSSH: the
// text "openssh-key-v1", a zero byte, then the names of the cipher and of the
// key derivation, then its options, which are a salt and the rounds.
func kdfRounds(b []byte) uint32 {
	b, ok := bytes.CutPrefix(b, []byte("openssh-key-v1\x00"))
	next := func() []byte {
		if len(b) < 4 || uint64(binary.BigEndian.Uint32(b)) > uint64(len(b)-4) {
			b = nil
			return nil
		}
		n := binary.BigEndian.Uint32(b)
		part := b[4 : 4+n]
		b = b[4+n:]
		return part
	}
	if !ok {
		return 0
	}
	next()
	next()
	b = next()
	next()
	if len(b) != 4 {
		return 0
	}
	return binary.BigEndian.Uint32(b)
}

// readHostKey checks a host key as it came over the wire and returns its
// fingerprint.
func readHostKey(keyType string, key []byte) (string, error) {
	k, err := ssh.ParsePublicKey(key)
	if err != nil {
		return "", fmt.Errorf("the host key cannot be read: %w", err)
	}
	if k.Type() != keyType {
		return "", fmt.Errorf("the host key has the type %s and came as %q", k.Type(), Visible(keyType, 60))
	}
	return ssh.FingerprintSHA256(k), nil
}
