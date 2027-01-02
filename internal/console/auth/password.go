package auth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
	"golang.org/x/text/unicode/norm"

	"provaset/internal/brand"
	"provaset/internal/console/core"
)

// Length of a password, in characters and in bytes.
const (
	MinPassword      = 12
	maxPasswordBytes = 1024
)

// params is the cost of one hash.
type params struct {
	memory uint32 // KiB
	passes uint32
	lanes  uint8
}

// least is the minimum of the OWASP Password Storage Cheat Sheet for argon2id.
var least = params{memory: 19 * 1024, passes: 2, lanes: 1}

// defaultParams costs about 60 ms on one core of a small server and 46 MiB.
var defaultParams = params{memory: 46 * 1024, passes: 2, lanes: 1}

const (
	saltBytes = 16
	hashBytes = 32

	// atOnce is the number of hashes that are computed at the same time, and
	// maxWaiting how many more may wait. Logins can therefore not use up the
	// memory of the console.
	atOnce     = 2
	maxWaiting = 32
)

// hasher makes and checks password hashes. The text form is the one that the
// reference implementation of argon2 prints:
//
//	$argon2id$v=19$m=47104,t=2,p=1$<salt>$<hash>
type hasher struct {
	params  params
	slots   chan struct{}
	waiting atomic.Int32
	// nobody is a hash that no password has. It is checked in place of the one
	// of a user who does not exist, and costs the same.
	nobody string

	// These are for tests: the largest number of hashes at the same time, and
	// how many there were.
	running, peak, count atomic.Int32

	// took is how long the last comparison took, in nanoseconds.
	took atomic.Int64
}

// pause waits as long as a comparison takes, and costs nothing.
func (h *hasher) pause(ctx context.Context) {
	t := time.NewTimer(min(time.Duration(h.took.Load()), time.Second))
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

func newHasher(p params) *hasher {
	h := &hasher{params: p, slots: make(chan struct{}, atOnce)}
	random := make([]byte, saltBytes+hashBytes)
	rand.Read(random)
	h.nobody = encode(p, random[:saltBytes], random[saltBytes:])
	return h
}

var b64 = base64.RawStdEncoding.Strict()

func encode(p params, salt, hash []byte) string {
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, p.memory, p.passes, p.lanes, b64.EncodeToString(salt), b64.EncodeToString(hash))
}

// decode reads a stored hash. It refuses a cost that nobody has configured,
// so that a changed database cannot stop the console with one login.
func decode(s string) (p params, salt, hash []byte, err error) {
	bad := func() (params, []byte, []byte, error) {
		return params{}, nil, nil, errors.New("auth: a stored password hash cannot be read")
	}
	parts := strings.Split(s, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" || parts[2] != "v="+strconv.Itoa(argon2.Version) {
		return bad()
	}
	if n, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &p.memory, &p.passes, &p.lanes); n != 3 || err != nil {
		return bad()
	}
	salt, err1 := b64.DecodeString(parts[4])
	hash, err2 := b64.DecodeString(parts[5])
	if err1 != nil || err2 != nil || len(salt) < 8 || len(salt) > 64 || len(hash) < 16 || len(hash) > 64 ||
		p.memory < 8 || p.memory > 256*1024 || p.passes < 1 || p.passes > 16 || p.lanes < 1 || p.lanes > 8 {
		return bad()
	}
	return p, salt, hash, nil
}

// compute runs argon2id when one of the slots is free.
func (h *hasher) compute(ctx context.Context, p params, secret, salt []byte, n int) ([]byte, error) {
	if h.waiting.Add(1) > maxWaiting {
		h.waiting.Add(-1)
		return nil, &core.Error{Code: core.CodeUnavailable, Message: "Too many people are signing in right now. Try again in a moment."}
	}
	select {
	case h.slots <- struct{}{}:
		h.waiting.Add(-1)
	case <-ctx.Done():
		h.waiting.Add(-1)
		return nil, ctx.Err()
	}
	defer func() { <-h.slots }()
	h.count.Add(1)
	now := h.running.Add(1)
	defer h.running.Add(-1)
	for old := h.peak.Load(); now > old && !h.peak.CompareAndSwap(old, now); old = h.peak.Load() {
	}
	return argon2.IDKey(secret, salt, p.passes, p.memory, p.lanes, uint32(n)), nil
}

// hash makes a hash with the current cost and a new salt.
func (h *hasher) hash(ctx context.Context, password string) (string, error) {
	salt := make([]byte, saltBytes)
	rand.Read(salt)
	sum, err := h.compute(ctx, h.params, normal(password), salt, hashBytes)
	if err != nil {
		return "", err
	}
	return encode(h.params, salt, sum), nil
}

// verify compares a password with a stored hash. old is true when the hash was
// made with another cost than the current one and should be made again.
func (h *hasher) verify(ctx context.Context, stored, password string) (ok, old bool, err error) {
	p, salt, want, err := decode(stored)
	if err != nil {
		return false, false, core.Internal(err)
	}
	begin := time.Now()
	got, err := h.compute(ctx, p, normal(password), salt, len(want))
	if err != nil {
		return false, false, err
	}
	h.took.Store(int64(time.Since(begin)))
	return subtle.ConstantTimeCompare(got, want) == 1, p != h.params, nil
}

// normal is the form of a password that is hashed. The same letter with an
// accent is one character on one keyboard and two on another.
func normal(password string) []byte { return norm.NFC.Bytes([]byte(password)) }

//go:embed common.txt
var commonText string

// common are words and phrases that everybody tries first, in lower case and
// without signs between the letters.
var common = sync.OnceValue(func() map[string]bool {
	out := map[string]bool{}
	for line := range strings.Lines(commonText) {
		if line = strings.TrimSpace(line); line != "" && line[0] != '#' {
			out[line] = true
		}
	}
	return out
})

// rows are orders of keys and letters that a finger or a thought follows.
var rows = []string{
	"012345678901234567890123456789", "abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyz",
	"qwertyuiopasdfghjklzxcvbnm", "qwertzuiopasdfghjklyxcvbnm", "azertyuiopqsdfghjklmwxcvbn",
	"1234567890qwertyuiop", "1234567890qwertzuiop", "1234567890azertyuiop",
	"1qaz2wsx3edc4rfv5tgb6yhn7ujm8ik9ol0p", "1q2w3e4r5t6y7u8i9o0p", "q1w2e3r4t5y6u7i8o9p0", "qazwsxedcrfvtgbyhnujmikolp",
}

// checkPassword says what is wrong with a new password. There are no rules
// about digits and signs: they make passwords worse. It refuses what is short,
// what is the name of the user or the product, and what everybody tries.
func checkPassword(field, password string, names ...string) error {
	switch n := utf8.RuneCountInString(password); {
	case !utf8.ValidString(password):
		return core.Invalidf(field, "This password has bytes that are no text.")
	case n < MinPassword:
		return core.Invalidf(field, "A password has at least %d characters. This one has %d. A sentence works well.", MinPassword, n)
	case len(password) > maxPasswordBytes:
		return core.Invalidf(field, "A password has at most %d bytes.", maxPasswordBytes)
	}
	only := func(keep func(rune) bool) func(string) string {
		return func(s string) string {
			return strings.Map(func(r rune) rune {
				if keep(r) {
					return unicode.ToLower(r)
				}
				return -1
			}, s)
		}
	}
	letters := only(unicode.IsLetter)
	plain := only(func(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) })
	// "Password-2026!" is "password" with a decoration. With more than eight
	// signs around the word it is something else.
	word := letters(password)
	if utf8.RuneCountInString(password)-utf8.RuneCountInString(word) > 8 {
		word = ""
	}
	for _, name := range append([]string{brand.Name}, names...) {
		if l := letters(name); len(l) >= 3 && word == l || plain(name) != "" && plain(password) == plain(name) {
			return core.Invalidf(field, "This password is your name or the name of the product. Take another one.")
		}
	}
	if common()[plain(password)] || common()[word] || tooSimple(plain(password)) || tooSimple(strings.ToLower(password)) {
		return core.Invalidf(field, "This password is one of those that everybody tries first. Take another one.")
	}
	return nil
}

// tooSimple finds passwords that are long and say little: a few different
// characters, a short piece repeated, or a row of keys.
func tooSimple(s string) bool {
	runes := []rune(s)
	if len(runes) == 0 {
		return false
	}
	seen := map[rune]bool{}
	for _, r := range runes {
		seen[r] = true
	}
	if len(seen) < 5 {
		return true
	}
	for n := 1; n < MinPassword && n <= len(runes)/2; n++ {
		repeats := true
		for i := n; i < len(runes) && repeats; i++ {
			repeats = runes[i] == runes[i-n]
		}
		if repeats {
			return true
		}
	}
	backwards := slices.Clone(runes)
	slices.Reverse(backwards)
	for _, row := range rows {
		if len(s) >= MinPassword-2 && (strings.Contains(row, s) || strings.Contains(row, string(backwards))) {
			return true
		}
	}
	return false
}

// pick returns a random character of the alphabet.
func pick(alphabet string) byte {
	n, err := rand.Int(rand.Reader, big.NewInt(int64(len(alphabet))))
	if err != nil {
		panic(err) // crypto/rand does not fail
	}
	return alphabet[n.Int64()]
}

// oneTimePassword makes a password that a person can read to another one:
// four words that mean nothing and four digits, "bado-nemi-4821-lugo-reva".
// It has 65 bits. It works for OneTimePasswordLife and for one thing, to
// choose a new password.
func oneTimePassword() string {
	const consonants, vowels, digits = "bdghjklmnrstvwz", "aeiou", "0123456789"
	var b strings.Builder
	for i := range 5 {
		if i > 0 {
			b.WriteByte('-')
		}
		for j := range 4 {
			switch {
			case i == 2:
				b.WriteByte(pick(digits))
			case j%2 == 0:
				b.WriteByte(pick(consonants))
			default:
				b.WriteByte(pick(vowels))
			}
		}
	}
	return b.String()
}
