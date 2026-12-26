package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"

	"provaset/internal/brand"
)

// One-time codes of RFC 6238 with the values that every authenticator app
// knows: SHA-1, 6 digits, 30 seconds. SHA-1 is no weakness here, because HMAC
// does not need a hash without collisions.
const (
	totpPeriod = 30 * time.Second
	totpDigits = 6
	// totpDrift is how many steps the clock of a phone may be off.
	totpDrift = 1
	// totpSecretBytes is the length that RFC 4226 recommends.
	totpSecretBytes = 20
)

// totpStep is the number of the 30 seconds that t lies in.
func totpStep(t time.Time) int64 { return t.Unix() / int64(totpPeriod/time.Second) }

// hotp is the code of RFC 4226 for one counter.
func hotp(secret []byte, counter int64, digits int) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(counter))
	mac := hmac.New(sha1.New, secret)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	at := sum[len(sum)-1] & 0x0f
	n := binary.BigEndian.Uint32(sum[at:at+4]) & 0x7fffffff
	mod := uint32(1)
	for range digits {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", digits, n%mod)
}

// matchTOTP returns the step that a code belongs to. It compares with every
// step that is allowed, so the time does not tell which one fits.
func matchTOTP(secret []byte, code string, now time.Time) (step int64, ok bool) {
	for s := totpStep(now) - totpDrift; s <= totpStep(now)+totpDrift; s++ {
		if subtle.ConstantTimeCompare([]byte(hotp(secret, s, totpDigits)), []byte(code)) == 1 {
			step, ok = s, true
		}
	}
	return step, ok
}

func newTOTPSecret() []byte {
	secret := make([]byte, totpSecretBytes)
	rand.Read(secret)
	return secret
}

var secretText = base32.StdEncoding.WithPadding(base32.NoPadding)

// totpURL is the address that an authenticator app reads from a QR code.
func totpURL(host, user string, secret []byte) string {
	issuer := brand.Name
	if host != "" {
		issuer += " " + strings.ReplaceAll(host, ":", " ") // a colon ends the issuer in a label
	}
	q := url.Values{}
	q.Set("secret", secretText.EncodeToString(secret))
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", fmt.Sprint(totpDigits))
	q.Set("period", fmt.Sprint(int(totpPeriod/time.Second)))
	// Apps read "+" as a plus sign.
	return "otpauth://totp/" + url.PathEscape(issuer+":"+user) + "?" + strings.ReplaceAll(q.Encode(), "+", "%20")
}

// cleanCode takes the spaces and hyphens out that people type into a code.
func cleanCode(code string) string {
	return strings.ToLower(strings.Map(func(r rune) rune {
		if r == ' ' || r == '-' || r == '\t' || r == '\n' || r == '\r' || r == '\u00a0' {
			return -1
		}
		return r
	}, code))
}

func isTOTP(code string) bool {
	return len(code) == totpDigits && strings.Trim(code, "0123456789") == ""
}
