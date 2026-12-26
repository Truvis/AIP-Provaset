package auth

import (
	"crypto/sha256"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"time"

	"provaset/internal/console/core"
)

// throttle slows down guessing (docs/CONSOLE.md section 5, "Throttling").
//
// Every attempt has several keys: the account together with the address, the
// address alone, and the account alone. Each key counts its failed attempts,
// and after each one the next attempt has to wait longer, up to a limit. No
// key is ever closed for good.
//
// An attempt counts as failed from the moment it begins and is taken back
// when it was right. Otherwise a hundred attempts at the same time would all
// pass before the first one has failed.
//
// The keys of the account alone and of the address alone do not hold for an address
// from which the user has signed in before, and no key but its own holds for a
// browser in which he has (browser.go). Somebody who fails on purpose, from any
// number of addresses or from the address of an admin, can therefore not keep an
// admin out.
type throttle struct {
	now func() time.Time

	mu      sync.Mutex
	entries map[key]entry
}

// key names what is counted. The hash bounds the memory for a long name.
type key struct {
	limit *limit
	id    [16]byte
}

type entry struct {
	failures int
	last     time.Time
	until    time.Time
}

// limit says how long to wait: nothing for the first free failures, then
// first, then twice as long each time, at most cap. first is below cap.
type limit struct {
	free       int
	first, cap time.Duration
}

var (
	// passwordPair: one address on one account. A person who mistypes waits a
	// second or two.
	passwordPair = &limit{0, time.Second, time.Minute}
	// passwordAddress: one address on any account. An office behind one
	// address has some mistakes free.
	passwordAddress = &limit{20, 2 * time.Second, time.Minute}
	// passwordAccount: any address on one account.
	passwordAccount = &limit{10, 2 * time.Second, time.Minute}
	// A one-time code has a million values, and three of them fit at a time.
	// Whoever is here knows the password already. The longer limit keeps the
	// chance to guess one below one in a thousand a day.
	codePair    = &limit{0, time.Second, 5 * time.Minute}
	codeAccount = &limit{5, 2 * time.Second, 5 * time.Minute}
	// setupAddress: tokens of the first start.
	setupAddress = &limit{2, 2 * time.Second, time.Minute}
)

const (
	// forget is how long a key is remembered after its last failure.
	forget = time.Hour
	// maxEntries bounds the memory.
	maxEntries = 50_000
)

func (l *limit) delay(failures int) time.Duration {
	n := failures - l.free
	if n <= 0 {
		return 0
	}
	d := l.first
	for range n - 1 {
		if d *= 2; d >= l.cap {
			return l.cap
		}
	}
	return d
}

func newThrottle(now func() time.Time) *throttle {
	return &throttle{now: now, entries: map[key]entry{}}
}

func makeKey(l *limit, parts ...string) key {
	h := sha256.New()
	for _, p := range parts {
		fmt.Fprintf(h, "%d:%s", len(p), p)
	}
	return key{l, [16]byte(h.Sum(nil))}
}

// addressKey is the part of an address that counts. A single IPv6 customer
// has at least a /64, so the addresses inside one count as one.
func addressKey(address string) string {
	addr, err := netip.ParseAddr(address)
	if err != nil {
		return address
	}
	if addr = addr.Unmap().WithZone(""); addr.Is6() {
		p, _ := addr.Prefix(64)
		return p.String()
	}
	return addr.String()
}

// attempt is one try that has begun.
type attempt struct {
	t    *throttle
	keys []key
}

// waiting returns how long the keys have to wait.
func (t *throttle) waiting(keys ...key) time.Duration {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.wait(t.now(), keys)
}

func (t *throttle) wait(now time.Time, keys []key) time.Duration {
	var wait time.Duration
	for _, k := range keys {
		if e, ok := t.entries[k]; ok && now.Sub(e.last) < forget {
			wait = max(wait, e.until.Sub(now))
		}
	}
	return wait
}

// begin counts an attempt, or refuses it with the time to wait. A refused
// attempt is not counted: it has learned nothing, and otherwise somebody who
// never stops would keep everybody else waiting.
func (t *throttle) begin(keys ...key) (*attempt, error) { return t.beginAlso(keys, nil) }

// beginAlso is begin for an attempt that counts under more keys than it has to wait
// for.
func (t *throttle) beginAlso(keys, also []key) (*attempt, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	if wait := t.wait(now, keys); wait > 0 {
		return nil, tooMany(wait)
	}
	if len(t.entries) >= maxEntries {
		t.shrink(now)
	}
	keys = slices.Concat(keys, also)
	for _, k := range keys {
		e := t.entries[k]
		if now.Sub(e.last) >= forget {
			e = entry{}
		}
		e.failures++
		e.last, e.until = now, now.Add(k.limit.delay(e.failures))
		t.entries[k] = e
	}
	return &attempt{t, keys}, nil
}

// succeeded takes the attempt back. The first key, the one that belongs to
// this person at this address, starts from zero. The others keep the failures
// that somebody else has made.
func (a *attempt) succeeded() { a.undo(true) }

// cancelled takes the attempt back when nobody found out whether it was right.
func (a *attempt) cancelled() { a.undo(false) }

func (a *attempt) undo(clearFirst bool) {
	a.t.mu.Lock()
	defer a.t.mu.Unlock()
	for i, k := range a.keys {
		e, ok := a.t.entries[k]
		if !ok {
			continue
		}
		e.failures--
		if e.failures <= 0 || i == 0 && clearFirst {
			delete(a.t.entries, k)
			continue
		}
		e.until = e.last.Add(k.limit.delay(e.failures))
		a.t.entries[k] = e
	}
}

// shrink drops what is forgotten, and the older half when that is not enough.
// Nobody can fill the table quickly to be forgotten: every entry costs a
// password hash.
func (t *throttle) shrink(now time.Time) {
	var times []time.Time
	for k, e := range t.entries {
		if now.Sub(e.last) >= forget {
			delete(t.entries, k)
		} else {
			times = append(times, e.last)
		}
	}
	if len(times) < maxEntries/2 {
		return
	}
	slices.SortFunc(times, time.Time.Compare)
	middle := times[len(times)/2]
	for k, e := range t.entries {
		if !e.last.After(middle) {
			delete(t.entries, k)
		}
	}
}

func tooMany(wait time.Duration) *core.Error {
	wait = roundUp(wait)
	return &core.Error{Code: core.CodeTooMany, Message: "Too many wrong tries. Try again in " + seconds(wait) + ".", RetryAfter: wait}
}

func roundUp(d time.Duration) time.Duration { return (d + time.Second - 1).Truncate(time.Second) }

// seconds writes a short time for people.
func seconds(d time.Duration) string {
	n := int(roundUp(d) / time.Second)
	switch {
	case n == 1:
		return "1 second"
	case n < 90:
		return fmt.Sprintf("%d seconds", n)
	}
	return fmt.Sprintf("%d minutes", (n+59)/60)
}
