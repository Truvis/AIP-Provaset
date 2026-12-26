package snmp

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // HMAC-SHA-96 of RFC 3414. Several makers offer nothing newer
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"slices"
	"strings"
)

// The user-based security model of SNMPv3: RFC 3414, the checksums with SHA-2 of RFC 7860
// and the encryption with AES of RFC 3826. MD5 and DES are not here on purpose. A user
// without a checksum or without encryption cannot be made.

type authKind struct {
	name string
	hash func() hash.Hash
	size int // of the checksum in the message
}

// The first is the default. SHA-1 stands last: as a checksum with a key it is not broken,
// and older releases of several makers have nothing else.
var authKinds = []authKind{
	{"sha256", sha256.New, 24}, // usmHMAC192SHA256AuthProtocol, RFC 7860 section 4.2.2
	{"sha224", sha256.New224, 16},
	{"sha384", sha512.New384, 32},
	{"sha512", sha512.New, 48},
	{"sha1", sha1.New, 12}, // usmHMACSHAAuthProtocol, RFC 3414 section 7
}

// AuthNames are the checksums that a user can have, the default first.
func AuthNames() []string {
	var out []string
	for _, k := range authKinds {
		out = append(out, k.name)
	}
	return out
}

// PrivacyNames are the kinds of encryption, the default first.
func PrivacyNames() []string { return []string{"aes128"} }

func authByName(name string) (authKind, error) {
	if name == "" {
		return authKinds[0], nil
	}
	i := slices.IndexFunc(authKinds, func(k authKind) bool { return k.name == name })
	if i < 0 {
		return authKind{}, fmt.Errorf("the checksum of a user is one of %s. MD5 is not used", strings.Join(AuthNames(), ", "))
	}
	return authKinds[i], nil
}

// CheckAlgorithms checks the names of a user's two algorithms, "" for the default.
func CheckAlgorithms(auth, privacy string) error {
	if _, err := authByName(auth); err != nil {
		return err
	}
	if privacy != "" && !slices.Contains(PrivacyNames(), privacy) {
		return fmt.Errorf("the encryption of a user is %s. DES is not used", strings.Join(PrivacyNames(), ", "))
	}
	return nil
}

// keys are the two keys of one user for one engine.
type keys struct {
	auth    authKind
	authKey []byte
	block   cipher.Block
}

// localize makes the key for one engine out of a password (RFC 3414 section 2.6 and
// appendix A.2). Another engine cannot use what it learns from the messages.
func localize(newHash func() hash.Hash, password, engine []byte) []byte {
	const total = 1 << 20
	h := newHash()
	chunk := bytes.Repeat(password, 4096/len(password)+1)
	for left := total; left > 0; left -= len(chunk) {
		h.Write(chunk[:min(left, len(chunk))])
	}
	key := h.Sum(nil)
	h.Reset()
	h.Write(key)
	h.Write(engine)
	h.Write(key)
	return h.Sum(nil)
}

func newKeys(auth, privacy string, authSecret, privacySecret, engine []byte) (*keys, error) {
	if err := CheckAlgorithms(auth, privacy); err != nil {
		return nil, err
	}
	kind, err := authByName(auth)
	if err != nil {
		return nil, err
	}
	if len(authSecret) < 8 || len(privacySecret) < 8 {
		return nil, errors.New("a user of SNMPv3 needs two secrets of at least 8 characters, one for the checksum and one for the encryption")
	}
	// RFC 3826 section 1.2.1: the first 128 bits of the localized key.
	block, err := aes.NewCipher(localize(kind.hash, privacySecret, engine)[:16])
	if err != nil {
		return nil, err
	}
	return &keys{auth: kind, authKey: localize(kind.hash, authSecret, engine), block: block}, nil
}

// sum is the checksum over a whole message whose field for it is zero.
func (k *keys) sum(message []byte) []byte {
	h := hmac.New(k.auth.hash, k.authKey)
	h.Write(message)
	return h.Sum(nil)[:k.auth.size]
}

// iv is the start value of RFC 3826 section 3.1.2.1.
func iv(boots, time uint32, salt []byte) []byte {
	out := binary.BigEndian.AppendUint32(nil, boots)
	out = binary.BigEndian.AppendUint32(out, time)
	return append(out, salt...)
}

// cfb runs AES in the mode CFB with blocks of 128 bits over a text, in both directions.
func (k *keys) cfb(start, text []byte, decrypt bool) []byte {
	out := make([]byte, len(text))
	last, stream := start, make([]byte, aes.BlockSize)
	for i := 0; i < len(text); i += aes.BlockSize {
		k.block.Encrypt(stream, last)
		part := text[i:min(i+aes.BlockSize, len(text))]
		for j, c := range part {
			out[i+j] = c ^ stream[j]
		}
		if last = out[i : i+len(part)]; decrypt {
			last = part
		}
		if len(last) < aes.BlockSize {
			break
		}
	}
	return out
}
