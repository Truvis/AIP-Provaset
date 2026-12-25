package auth

import (
	"net/url"
	"strings"
	"testing"
	"time"
)

// rfcKey is the key of the test values in RFC 4226 and RFC 6238.
var rfcKey = []byte("12345678901234567890")

// TestRFC6238 has the values of appendix B for SHA-1, with 8 digits.
func TestRFC6238(t *testing.T) {
	for unix, want := range map[int64]string{
		59: "94287082", 1111111109: "07081804", 1111111111: "14050471",
		1234567890: "89005924", 2000000000: "69279037", 20000000000: "65353130",
	} {
		at := time.Unix(unix, 0)
		if got := hotp(rfcKey, totpStep(at), 8); got != want {
			t.Errorf("at %d: got %s, want %s", unix, got, want)
		}
		// The console uses the last 6 digits of the same number.
		if step, ok := matchTOTP(rfcKey, want[2:], at); !ok || step != unix/30 {
			t.Errorf("at %d: %s is not accepted", unix, want[2:])
		}
	}
	if s := totpStep(time.Unix(1111111109, 0)); s != 0x23523EC {
		t.Errorf("the step is %x", s)
	}
}

// TestRFC4226 has the values of appendix D.
func TestRFC4226(t *testing.T) {
	for i, want := range []string{"755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489"} {
		if got := hotp(rfcKey, int64(i), 6); got != want {
			t.Errorf("counter %d: got %s, want %s", i, got, want)
		}
	}
}

func TestDrift(t *testing.T) {
	now := time.Unix(1111111111, 0)
	for steps := int64(-3); steps <= 3; steps++ {
		step, ok := matchTOTP(rfcKey, hotp(rfcKey, totpStep(now)+steps, 6), now)
		if want := steps >= -1 && steps <= 1; ok != want || ok && step != totpStep(now)+steps {
			t.Errorf("%d steps away: %v", steps, ok)
		}
	}
	for _, code := range []string{"", "00000", "0000000", "14050471"} {
		if _, ok := matchTOTP(rfcKey, code, now); ok {
			t.Errorf("%q is accepted", code)
		}
	}
}

func TestTOTPURL(t *testing.T) {
	raw := totpURL("scanner.example.com:8443", "m.okafor@example.com", rfcKey)
	u, err := url.Parse(raw)
	check(t, err)
	q := u.Query()
	if u.Scheme != "otpauth" || u.Host != "totp" || u.Path != "/Provaset scanner.example.com 8443:m.okafor@example.com" || strings.Contains(raw, "+") ||
		q.Get("secret") != "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" || q.Get("issuer") != "Provaset scanner.example.com 8443" || q.Get("period") != "30" || q.Get("digits") != "6" || q.Get("algorithm") != "SHA1" {
		t.Errorf("got %s", raw)
	}
	if n := len(newTOTPSecret()); n != 20 {
		t.Errorf("a secret has %d bytes", n)
	}
}
