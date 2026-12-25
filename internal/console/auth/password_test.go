package auth

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"sync"
	"testing"

	"golang.org/x/text/unicode/norm"

	"provaset/internal/console/core"
)

func TestCost(t *testing.T) {
	// CONSOLE.md section 5: at least 19 MiB, 2 passes and 1 lane.
	if p := defaultParams; p.memory < 19*1024 || p.passes < 2 || p.lanes < 1 || least != (params{19 * 1024, 2, 1}) {
		t.Errorf("a hash costs %+v", p)
	}
	h := newHasher(defaultParams)
	stored, err := h.hash(ctx, goodPassword)
	check(t, err)
	if !regexp.MustCompile(`^\$argon2id\$v=19\$m=47104,t=2,p=1\$[A-Za-z0-9+/]{22}\$[A-Za-z0-9+/]{43}$`).MatchString(stored) {
		t.Errorf("the stored hash is %s", stored)
	}
	ok, old, err := h.verify(ctx, stored, goodPassword)
	if !ok || old || err != nil {
		t.Errorf("the right password: %v, %v, %v", ok, old, err)
	}
	if p, _, _, err := decode(h.nobody); err != nil || p != defaultParams {
		t.Errorf("an unknown user costs %+v, %v", p, err)
	}
}

func TestVerify(t *testing.T) {
	h := newHasher(fast)
	stored, err := h.hash(ctx, "caf\u00e9 at the harbour")
	check(t, err)
	again, err := h.hash(ctx, "caf\u00e9 at the harbour")
	check(t, err)
	if stored == again {
		t.Error("two hashes of one password are the same: there is no salt")
	}
	for password, want := range map[string]bool{
		"caf\u00e9 at the harbour":                  true,
		norm.NFD.String("caf\u00e9 at the harbour"): true, // the same text from another keyboard
		"cafe at the harbour":                       false,
		"caf\u00e9 at the harbour ":                 false,
		"":                                          false,
	} {
		if ok, _, err := h.verify(ctx, stored, password); ok != want || err != nil {
			t.Errorf("%q: %v, %v", password, ok, err)
		}
	}
	if ok, _, err := h.verify(ctx, h.nobody, ""); ok || err != nil {
		t.Errorf("nobody has a password: %v, %v", ok, err)
	}
	// A value of argon2id from the reference implementation (argon2 command,
	// "-id -t 2 -m 16 -p 1", password "password", salt "somesalt").
	const reference = "$argon2id$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc"
	if ok, old, err := h.verify(ctx, reference, "password"); !ok || !old || err != nil {
		t.Errorf("the reference value: %v, %v, %v", ok, old, err)
	}
}

func TestDecodeRefuses(t *testing.T) {
	salt, hash := "c29tZXNhbHRzb21lc2FsdA", "CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc"
	for name, s := range map[string]string{
		"empty":          "",
		"plain text":     goodPassword,
		"argon2i":        "$argon2i$v=19$m=64,t=1,p=1$" + salt + "$" + hash,
		"old version":    "$argon2id$v=16$m=64,t=1,p=1$" + salt + "$" + hash,
		"huge memory":    "$argon2id$v=19$m=4194304,t=1,p=1$" + salt + "$" + hash,
		"endless":        "$argon2id$v=19$m=64,t=4294967295,p=1$" + salt + "$" + hash,
		"no pass":        "$argon2id$v=19$m=64,t=0,p=1$" + salt + "$" + hash,
		"no lane":        "$argon2id$v=19$m=64,t=1,p=0$" + salt + "$" + hash,
		"no memory":      "$argon2id$v=19$m=0,t=1,p=1$" + salt + "$" + hash,
		"short hash":     "$argon2id$v=19$m=64,t=1,p=1$" + salt + "$AAAA",
		"no hash":        "$argon2id$v=19$m=64,t=1,p=1$" + salt + "$",
		"one part more":  "$argon2id$v=19$m=64,t=1,p=1$" + salt + "$" + hash + "$",
		"no base64 text": "$argon2id$v=19$m=64,t=1,p=1$" + salt + "$?" + hash[1:],
	} {
		if _, _, _, err := decode(s); err == nil {
			t.Errorf("%s is accepted", name)
		}
		if ok, _, err := newHasher(fast).verify(ctx, s, ""); ok || err == nil {
			t.Errorf("%s: a login with it gives %v, %v", name, ok, err)
		}
	}
}

// TestTwoAtATime: logins cannot use up the memory.
func TestTwoAtATime(t *testing.T) {
	h := newHasher(params{memory: 4096, passes: 2, lanes: 1})
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if _, err := h.hash(ctx, goodPassword); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if n := h.peak.Load(); n != atOnce {
		t.Errorf("%d hashes at the same time, want %d", n, atOnce)
	}
	// More than can wait are sent away, and somebody who has gone does not
	// wait any more.
	for range atOnce {
		h.slots <- struct{}{}
	}
	gone, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := h.hash(gone, "x"); !errors.Is(err, context.Canceled) {
		t.Errorf("got %v", err)
	}
	h.waiting.Store(maxWaiting)
	_, err := h.hash(ctx, "x")
	wantCode(t, err, core.CodeUnavailable)
	if n := h.waiting.Load(); n != maxWaiting {
		t.Errorf("%d are waiting", n)
	}
}

func TestCheckPassword(t *testing.T) {
	for password, says := range map[string]string{
		"short":                        "at least 12",
		"elevenchars":                  "This one has 11",
		"éééééé":                       "This one has 6", // characters, not bytes
		strings.Repeat("word ", 300):   "at most 1024 bytes",
		"twelve \xff bytes here":       "no text",
		"Provaset2026":                 "name of the product",
		"p.r.o.v.a.s.e.t!":             "name of the product",
		"m.okafor2026":                 "your name",
		"M.Okafor!!!!":                 "your name",
		"123.audit.99":                 "your name",
		"password1234":                 "tries first",
		"Password-2026!":               "tries first",
		"PASSWORDPASSWORD":             "tries first",
		"correct horse battery staple": "tries first",
		"Letmein!!2026":                "tries first",
		"admin1234567":                 "tries first",
		"aaaaaaaaaaaa":                 "tries first",
		"abababababab":                 "tries first",
		"zebrazebrazebra":              "tries first",
		"123456789012":                 "tries first",
		"098765432109":                 "tries first",
		"qwertyuiopas":                 "tries first",
		"Abcdefghijkl":                 "tries first",
		"1q2w3e4r5t6y":                 "tries first",
		"1qaz2wsx3edc":                 "tries first",
		"111122223333":                 "tries first",
		"            ":                 "tries first",
		goodPassword:                   "",
		"xK9#mP2$vL7q":                 "",
		"bado-nemi-4821-lugo-reva":     "",
		"monkey 4711 2893 1182 0099":   "", // a common word with a long number
		"password manager on my phone": "", // begins with one and is a sentence
		"Der Bus kommt nie um acht":    "",
		"пароль для самого себя": "",
		"月が海の上に昇るのを見ていた":         "",
	} {
		err := checkPassword("new", password, "m.okafor", "audit")
		if says == "" {
			if err != nil {
				t.Errorf("%q is refused: %v", password, err)
			}
			continue
		}
		var e *core.Error
		if !errors.As(err, &e) || e.Field != "new" || !strings.Contains(e.Message, says) {
			t.Errorf("%q: got %v, want %q", password, err, says)
		}
		if e != nil && len(password) > 5 && strings.Contains(e.Message, password) {
			t.Errorf("the message quotes the password %q", password)
		}
	}
}

func TestCommonWords(t *testing.T) {
	if n := len(common()); n < 300 {
		t.Errorf("only %d words", n)
	}
	for w := range common() {
		if strings.ToLower(w) != w || strings.Trim(w, "abcdefghijklmnopqrstuvwxyz0123456789") != "" {
			t.Errorf("%q can never match", w)
		}
	}
}

func TestOneTimePassword(t *testing.T) {
	seen := map[string]bool{}
	form := regexp.MustCompile(`^[a-z]{4}-[a-z]{4}-[0-9]{4}-[a-z]{4}-[a-z]{4}$`)
	for range 1000 {
		p := oneTimePassword()
		if !form.MatchString(p) || seen[p] || checkPassword("x", p) != nil {
			t.Fatalf("%q", p)
		}
		seen[p] = true
	}
}
