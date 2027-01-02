package collect

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

var question = []string{"stat", "-L", "-c", "%s %f", "--", "/etc/os-release"}

// TestRestFollowsWork: over 50 commands the machine works during at most 31 % of
// the time. It is 30 % and a bit, because nothing follows the last command.
func TestRestFollowsWork(t *testing.T) {
	const ms = time.Millisecond
	for name, c := range map[string]struct {
		takes func(n int) time.Duration
		rest  time.Duration // OpenOptions.Rest
		share [2]float64
	}{
		"5 ms":                         {func(int) time.Duration { return 5 * ms }, 0, [2]float64{0.29, 0.31}},
		"slower and slower":            {func(n int) time.Duration { return time.Duration(8*n+1) * ms }, 0, [2]float64{0.29, 0.31}},
		"up and down":                  {func(n int) time.Duration { return []time.Duration{2 * ms, 400 * ms, 30 * ms}[n%3] }, 0, [2]float64{0.29, 0.31}},
		"longer than the longest rest": {func(int) time.Duration { return 9 * time.Second }, 0, [2]float64{0.89, 0.91}},
		"none, for tests":              {func(int) time.Duration { return 5 * ms }, -1, [2]float64{1, 1}},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				d, n, work := debianDevice(3, 2), 0, time.Duration(0)
				d.takes = func([]string) time.Duration { n++; work += c.takes(n); return c.takes(n) }
				tr := d.open(t, func(o *OpenOptions) { o.Rest = c.rest })
				begin := time.Now()
				for range 50 {
					if _, err := tr.Run(t.Context(), question, 0); err != nil {
						t.Fatal(err)
					}
				}
				if share := work.Seconds() / time.Since(begin).Seconds(); n != 50 || share < c.share[0] || share > c.share[1] {
					t.Errorf("%d commands, the machine worked %.1f %% of the time, want %.0f to %.0f", n, 100*share, 100*c.share[0], 100*c.share[1])
				}
			})
		})
	}
}

// TestRestOfAScan: 55 commands of 5 ms cost 0.6 seconds more.
func TestRestOfAScan(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := debianDevice(3, 2)
		d.takes = func([]string) time.Duration { return 5 * time.Millisecond }
		tr := d.open(t)
		begin := time.Now()
		for range 55 {
			if _, err := tr.Run(t.Context(), question, 0); err != nil {
				t.Fatal(err)
			}
		}
		if more := time.Since(begin) - 55*5*time.Millisecond; more < 600*time.Millisecond || more > 660*time.Millisecond {
			t.Errorf("%s more", more)
		}
	})
}

// TestGentleRest: a gentle scan works during a tenth of the time. When its pauses have used up
// what they may, the usual ones follow.
func TestGentleRest(t *testing.T) {
	const ms = time.Millisecond
	for name, c := range map[string]struct {
		takes, most time.Duration
		want        time.Duration // of the pauses behind 20 commands but the last one, and behind the login
	}{
		"a tenth of the time":    {20 * ms, 0, (50 + 19*180) * ms},
		"a short command":        {ms, 0, 20 * 50 * ms},
		"a command of 3 seconds": {3 * time.Second, 0, 50*ms + 190*time.Second},
		"no more than its part":  {20 * ms, 950 * ms, (50+5*180)*ms + 14*140*ms/3},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				d := debianDevice(3, 2)
				d.takes = func([]string) time.Duration { return c.takes }
				tr := d.open(t, func(o *OpenOptions) { o.Gentle, o.GentleFor = true, c.most })
				begin := time.Now()
				for range 20 {
					if _, err := tr.Run(t.Context(), question, 0); err != nil {
						t.Fatal(err)
					}
				}
				if pauses := time.Since(begin) - 20*c.takes; max(pauses-c.want, c.want-pauses) > ms {
					t.Errorf("%s of pauses, want %s", pauses, c.want)
				}
			})
		})
	}
}

// TestRestEnds: whoever stops a scan does not wait for the rest, and nothing is
// sent after it.
func TestRestEnds(t *testing.T) {
	for name, c := range map[string]struct {
		stop func(cancel func(), tr Transport)
		want error
	}{
		"the scan is cancelled":    {func(cancel func(), _ Transport) { cancel() }, context.Canceled},
		"the connection is closed": {func(_ func(), tr Transport) { tr.Close() }, ErrConnectionLost},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				d := debianDevice(3, 2)
				d.takes = func([]string) time.Duration { return 5 * time.Second }
				tr := d.open(t)
				if _, err := tr.Run(t.Context(), question, 0); err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				time.AfterFunc(100*time.Millisecond, func() { c.stop(cancel, tr) })
				begin := time.Now()
				if _, err := tr.Run(ctx, question, 0); !errors.Is(err, c.want) {
					t.Errorf("%v, want %v", err, c.want)
				}
				if took := time.Since(begin); took != 100*time.Millisecond {
					t.Errorf("it came back after %s", took)
				}
				if n := len(d.asked()); n != 1 {
					t.Errorf("%d commands", n)
				}
			})
		})
	}
}
