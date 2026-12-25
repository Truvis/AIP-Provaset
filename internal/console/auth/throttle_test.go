package auth

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"provaset/internal/console/core"
)

func TestDelay(t *testing.T) {
	for _, tc := range []struct {
		l    *limit
		want []time.Duration // after the first, second, ... failure
	}{
		{&limit{0, time.Second, 10 * time.Second}, []time.Duration{1, 2, 4, 8, 10, 10}},
		{&limit{2, 2 * time.Second, 5 * time.Second}, []time.Duration{0, 0, 2, 4, 5, 5}},
	} {
		for i, want := range tc.want {
			if got := tc.l.delay(i + 1); got != want*time.Second {
				t.Errorf("%+v after %d failures: %s, want %s", *tc.l, i+1, got, want*time.Second)
			}
		}
	}
	if d := passwordPair.delay(1 << 30); d != time.Minute {
		t.Errorf("after very many failures: %s", d)
	}
}

func TestAddressKey(t *testing.T) {
	for a, b := range map[string]string{
		"2001:db8:1:2::5":  "2001:db8:1:2:ffff::9", // one customer
		"::ffff:192.0.2.7": "192.0.2.7",
		"fe80::1%eth0":     "fe80::1",
	} {
		if addressKey(a) != addressKey(b) {
			t.Errorf("%s and %s are two", a, b)
		}
	}
	for a, b := range map[string]string{"192.0.2.7": "192.0.2.8", "2001:db8:1:2::5": "2001:db8:1:3::5"} {
		if addressKey(a) == addressKey(b) {
			t.Errorf("%s and %s are one", a, b)
		}
	}
}

func TestThrottleTable(t *testing.T) {
	now := start
	th := newThrottle(func() time.Time { return now })
	l := &limit{0, time.Second, 8 * time.Second}
	mine, theirs := makeKey(l, "mine"), makeKey(l, "a", "b")
	if makeKey(l, "ab") == theirs || makeKey(l, "a", "b", "") == theirs || makeKey(&limit{}, "a", "b") == theirs {
		t.Error("two keys are the same")
	}
	// Refused attempts do not count, so somebody who never stops does not make
	// the wait longer.
	a, err := th.begin(mine)
	check(t, err)
	for range 50 {
		if _, err := th.begin(mine); err == nil {
			t.Fatal("an attempt during the wait")
		}
	}
	now = now.Add(time.Second)
	if _, err = th.begin(mine); err != nil {
		t.Fatalf("after the wait: %v", err)
	}
	if w := th.waiting(mine); w != 2*time.Second {
		t.Errorf("the second wait is %s", w)
	}
	// One attempt is taken back.
	a.cancelled()
	if w := th.waiting(mine); w != time.Second {
		t.Errorf("after one was taken back: %s", w)
	}
	a.succeeded()
	if w := th.waiting(mine); w != 0 || len(th.entries) != 0 {
		t.Errorf("after a success: %s, %d entries", w, len(th.entries))
	}
	// An hour without a failure is forgotten.
	for range 5 {
		_, err := th.begin(theirs)
		check(t, err)
		now = now.Add(th.waiting(theirs))
	}
	now = now.Add(forget)
	_, err = th.begin(theirs)
	check(t, err)
	if w := th.waiting(theirs); w != time.Second {
		t.Errorf("after an hour: %s", w)
	}
	// The table does not grow without an end, and keeps what is new.
	for i := range maxEntries + 1000 {
		now = now.Add(time.Millisecond)
		_, err := th.begin(makeKey(l, fmt.Sprint(i)))
		check(t, err)
	}
	if n := len(th.entries); n > maxEntries {
		t.Errorf("%d entries", n)
	}
	if th.waiting(makeKey(l, fmt.Sprint(maxEntries+999))) == 0 {
		t.Error("the newest entry was dropped")
	}
}

// fails tries a wrong password and returns the wait that the answer names.
func (w *world) fails(name string, c core.Client) time.Duration {
	w.t.Helper()
	_, err := w.Auth.Login(ctx, name, "a wrong password", c)
	return wantCode(w.t, err, core.CodeUnauthenticated, "The user name or the password is wrong.").RetryAfter
}

func TestLoginIsSlowedDown(t *testing.T) {
	w := newWorld(t)
	w.admin()
	home := core.Client{Address: "10.10.4.20"}
	for _, want := range []time.Duration{1, 2, 4, 8, 16, 32, 60, 60} {
		if got := w.fails("m.okafor", home); got != want*time.Second {
			t.Fatalf("the wait is %s, want %s", got, want*time.Second)
		}
		// During the wait the right password does not help, and nothing is
		// computed.
		before := w.Auth.hasher.count.Load()
		w.pass(want*time.Second - time.Millisecond)
		_, err := w.Auth.Login(ctx, "m.okafor", goodPassword, home)
		if e := wantCode(t, err, core.CodeTooMany, "Try again in 1 second."); e.RetryAfter != time.Second {
			t.Errorf("RetryAfter is %s", e.RetryAfter)
		}
		if w.Auth.hasher.count.Load() != before {
			t.Error("a refused attempt costs a hash")
		}
		w.pass(time.Millisecond)
	}
	// There is no lock for good.
	w.login("m.okafor", goodPassword, home)
	if got := w.fails("m.okafor", home); got != time.Second {
		t.Errorf("after a login the wait begins at %s", got)
	}
}

func TestLoginIsSlowedDownPerAddress(t *testing.T) {
	w := newWorld(t)
	w.admin()
	// One address tries many accounts.
	c := core.Client{Address: "2001:db8:1:2::1"}
	for i := range passwordAddress.free {
		c.Address = fmt.Sprintf("2001:db8:1:2::%x", i+1)
		if got := w.fails(fmt.Sprint("user", i), c); got != time.Second {
			t.Fatalf("try %d: %s", i, got)
		}
	}
	w.fails("somebody", c)
	if got := w.fails("another", core.Client{Address: "2001:db8:1:3::1"}); got != time.Second {
		t.Errorf("a neighbour waits %s", got)
	}
	c.Address = "2001:db8:1:2:abcd::1"
	_, err := w.Auth.Login(ctx, "m.okafor", goodPassword, c)
	wantCode(t, err, core.CodeTooMany)
	w.login("m.okafor", goodPassword, desk)
}

// TestNobodyLocksAnAdminOut: somebody fails on the account of an admin from a
// new address each time and never stops.
func TestNobodyLocksAnAdminOut(t *testing.T) {
	w := newWorld(t)
	w.admin() // has signed in from desk
	attack := func(i int) error {
		_, err := w.Auth.Login(ctx, "m.okafor", "a wrong password", core.Client{Address: fmt.Sprintf("198.51.100.%d", i%250)})
		return err
	}
	tried, refused := 0, 0
	for i := range 600 { // ten minutes, one try a second
		if core.AsError(attack(i)).Code == core.CodeTooMany {
			refused++
		} else {
			tried++
		}
		w.pass(time.Second)
	}
	if tried > 30 || refused < 500 {
		t.Errorf("%d passwords were tried from many addresses, %d refused", tried, refused)
	}
	check(t, func() error { _, err := w.Auth.Login(ctx, "m.okafor", goodPassword, desk); return err }())
	// The memory of addresses survives a restart, because it is the audit log.
	w.restart()
	for i := range 20 {
		attack(i)
	}
	if _, err := w.Auth.Login(ctx, "m.okafor", goodPassword, core.Client{Address: "203.0.113.1"}); core.AsError(err).Code != core.CodeTooMany {
		t.Errorf("a new address is not slowed down: %v", err)
	}
	w.login("m.okafor", goodPassword, desk)
}

// TestManyAtOnce: a hundred attempts at the same time are one attempt.
func TestManyAtOnce(t *testing.T) {
	w := newWorld(t)
	w.admin()
	before := w.Auth.hasher.count.Load()
	var wg sync.WaitGroup
	for range 100 {
		wg.Go(func() { w.Auth.Login(ctx, "m.okafor", "a wrong password", core.Client{Address: "198.51.100.1"}) })
	}
	wg.Wait()
	if n := w.Auth.hasher.count.Load() - before; n != 1 {
		t.Errorf("%d passwords were tried", n)
	}
}

// TestUnknownNamesLookTheSame compares everything that a stranger can see.
func TestUnknownNamesLookTheSame(t *testing.T) {
	w := newWorld(t)
	w.admin()
	for i := range 14 {
		type seen struct {
			text   string
			hashes int32
		}
		try := func(name string) seen {
			before := w.Auth.hasher.count.Load()
			_, err := w.Auth.Login(ctx, name, "a wrong password", core.Client{Address: fmt.Sprintf("198.51.100.%d", i)})
			return seen{core.AsError(err).Error(), w.Auth.hasher.count.Load() - before}
		}
		known, unknown := try("m.okafor"), try("nobody.knows")
		if known != unknown {
			t.Errorf("try %d: %+v and %+v", i, known, unknown)
		}
		if want := int32(1); i < passwordAccount.free && known.hashes != want {
			t.Errorf("try %d: %d hashes", i, known.hashes)
		}
	}
	for _, e := range w.auditLog(core.AuditFilter{Action: core.ActionLoginFailed}) {
		if !e.By.IsZero() {
			t.Errorf("the log names %+v, and nobody was signed in", e.By)
		}
		known := e.Object.Name == "m.okafor" && e.Details["name_hash"] == ""
		unknown := e.Object == core.Object{} && len(e.Details["name_hash"]) == 16
		if known == unknown || strings.Contains(fmt.Sprint(e), "nobody.knows") {
			t.Errorf("entry %+v", e)
		}
	}
}
