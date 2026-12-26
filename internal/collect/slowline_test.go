package collect

import (
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/crypto/ssh"
)

const dpkgStatus = "/var/lib/dpkg/status"

// readsList reports whether a command reads the list of packages.
func readsList(argv []string) bool { return argv[0] == "head" && slices.Contains(argv, dpkgStatus) }

// TestPackageListOnASlowLine: 3 MB at 1 Mbit/s take 25 seconds, longer than any
// question may take. The list is complete all the same.
func TestPackageListOnASlowLine(t *testing.T) {
	for _, limits := range []bool{false, true} { // the command timeout on the machine must not cut it off
		synctest.Test(t, func(t *testing.T) {
			d := debianDevice(6000, 2)
			d.limits = limits
			d.rate = 125_000
			if n := len(d.files[dpkgStatus]); n < 3_000_000 || n > 3_300_000 {
				t.Fatalf("the list has %d bytes", n)
			}
			tr := d.open(t)
			begin := time.Now()
			facts, err := Collect(t.Context(), tr, nil)
			if err != nil || len(facts.Pkg) != 6000 {
				t.Fatalf("%v, %d packages, %+v", err, len(facts.Pkg), facts.Unknown)
			}
			if took := time.Since(begin); took < 24*time.Second || took > 40*time.Second {
				t.Errorf("it took %s", took)
			}
		})
	}
}

// TestLongAnswers: what ends an answer that may be long, and what it is called.
func TestLongAnswers(t *testing.T) {
	const second = time.Second
	for name, c := range map[string]struct {
		limit    int64 // bytes that the caller allows
		answer   func(d *device, ch ssh.Channel)
		from, to time.Duration
		says     string
	}{
		"a byte each 14 seconds": {64 << 20, func(d *device, ch ssh.Channel) {
			for _, err := io.WriteString(ch, "x"); err == nil; _, err = io.WriteString(ch, "x") {
				d.sleep(14 * second)
			}
		}, 10 * time.Minute, 10*time.Minute + 5*second, "not at its end after 10m0s"},
		"1 MB and then nothing": {64 << 20, func(d *device, ch ssh.Channel) {
			io.WriteString(ch, strings.Repeat("x", 1<<20))
			d.sleep(time.Hour)
		}, 15 * second, 20 * second, "not a byte for 15s"},
		"20 seconds of nothing at the start": {64 << 20, func(d *device, _ ssh.Channel) { d.sleep(20 * second) }, 15 * second, 20 * second, "not a byte for 15s"},
		"a usual question that dribbles": {1 << 20, func(d *device, ch ssh.Channel) {
			for range 100 {
				io.WriteString(ch, "x")
				d.sleep(second)
			}
		}, 15 * second, 20 * second, "no result after 15s"},
		"exactly the usual limit": {DefaultMaxOutputBytes, func(d *device, ch ssh.Channel) {
			for range 100 {
				io.WriteString(ch, "x")
				d.sleep(second)
			}
		}, 15 * second, 20 * second, "no result after 15s"},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				d := debianDevice(3, 2)
				d.special = func(argv []string, ch ssh.Channel) bool {
					if readsList(argv) {
						c.answer(d, ch)
					}
					return readsList(argv)
				}
				tr := d.open(t)
				begin := time.Now()
				_, err := tr.runCapped(t.Context(), []string{"head", "-c", "1", "--", dpkgStatus}, c.limit)
				took := time.Since(begin)
				if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), c.says) {
					t.Errorf("%v, want %q", err, c.says)
				}
				if took < c.from || took > c.to {
					t.Errorf("ended after %s, want %s to %s", took, c.from, c.to)
				}
				// The time limit is one, so the next question is asked.
				if _, err := tr.Stat(t.Context(), "/etc/os-release"); err != nil {
					t.Errorf("the next question: %v", err)
				}
			})
		})
	}
}

// TestLongAnswerEndsWithTheScan: the time of the machine holds for everything.
func TestLongAnswerEndsWithTheScan(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := debianDevice(6000, 2)
		d.rate = 10_000 // five minutes for the list
		tr := d.open(t)
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		begin := time.Now()
		if _, err := Collect(ctx, tr, nil); !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrConnectionLost) {
			t.Error(err)
		}
		if took := time.Since(begin); took > 65*time.Second {
			t.Errorf("ended after %s", took)
		}
	})
}
