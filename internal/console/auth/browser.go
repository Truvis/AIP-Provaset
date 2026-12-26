package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"strings"
	"time"

	"provaset/internal/console/core"
)

// The delays for failed logins stop somebody who guesses. They must not stop the
// person whose password is guessed. An address does not tell the two apart: behind
// an SSH tunnel, a proxy or the router of an office everybody has the same one.
//
// So a browser in which a user has signed in keeps a mark. A login with it waits
// only for its own failures, whatever others do at the same address or with the
// same name. The mark is worth nothing without the password, and whoever steals
// one gets a counter with the same growing delays as everybody else.
//
// A mark is a random number, the time it was made, and a keyed hash over both and
// the user. It names nobody and is not stored on the server.

const (
	// browserLife is how long a browser is known after its last login.
	browserLife = core.BrowserLife
	// maxBrowserMarks is how many people can share a browser.
	maxBrowserMarks = 4
	markBytes       = 16 + 8 + sha256.Size
)

func (b *base) markMAC(userID string, head []byte) []byte {
	mac := hmac.New(sha256.New, b.nameKey)
	mac.Write([]byte("known browser\x00" + userID + "\x00"))
	mac.Write(head)
	return mac.Sum(nil)
}

// knownBrowser returns the number of the mark that a user has in a browser, "" for
// none. marks is the cookie, which can say anything.
func (b *base) knownBrowser(userID, marks string) string {
	for i, mark := range strings.Split(marks, ".") {
		if i == maxBrowserMarks {
			break
		}
		if number := b.readMark(userID, mark); number != "" {
			return number
		}
	}
	return ""
}

func (b *base) readMark(userID, mark string) string {
	if len(mark) != base64.RawURLEncoding.EncodedLen(markBytes) {
		return ""
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(mark)
	if err != nil || !hmac.Equal(raw[24:], b.markMAC(userID, raw[:24])) {
		return ""
	}
	made := time.Unix(int64(binary.BigEndian.Uint64(raw[16:24])), 0)
	if now := b.Now(); made.After(now.Add(time.Minute)) || now.Sub(made) > browserLife {
		return ""
	}
	return string(raw[:16])
}

// markBrowser is the cookie after a login: a new mark for the user, and those that
// others have in the same browser.
func (b *base) markBrowser(userID, marks string) string {
	raw := make([]byte, 24, markBytes)
	rand.Read(raw[:16])
	binary.BigEndian.PutUint64(raw[16:], uint64(b.Now().Unix()))
	out := []string{base64.RawURLEncoding.EncodeToString(append(raw, b.markMAC(userID, raw)...))}
	for i, mark := range strings.Split(marks, ".") {
		if i == maxBrowserMarks || len(out) == maxBrowserMarks {
			break
		}
		// Whose mark it is cannot be told, only that it is not this user's.
		if len(mark) == base64.RawURLEncoding.EncodedLen(markBytes) && b.readMark(userID, mark) == "" {
			if _, err := base64.RawURLEncoding.Strict().DecodeString(mark); err == nil {
				out = append(out, mark)
			}
		}
	}
	return strings.Join(out, ".")
}
