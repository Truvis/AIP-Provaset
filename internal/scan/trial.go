package scan

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"time"

	"provaset/internal/device"
	"provaset/internal/document"
	"provaset/internal/model"
	"provaset/internal/realtest"
)

// Trial is what one real test said about one target, many times in a row. It is for people
// who write tests and for the proofs: nobody asks whether the target has the flaw.
type Trial struct {
	// Last is the entry that a report would have.
	Last model.Tried `json:"last"`
	// Runs counts the results.
	Runs map[model.TryResult]int `json:"runs"`
	// What one run has cost: the most connections besides that of the scan, the most
	// commands, and the bytes and the time in the middle.
	Connections   int     `json:"connections"`
	Commands      int     `json:"commands"`
	SentBytes     int64   `json:"sent_bytes"`
	ReceivedBytes int64   `json:"received_bytes"`
	MedianMS      float64 `json:"median_ms"`
}

// MaxTrials is how often a trial asks at most.
const MaxTrials = 1000

// Try runs one test against one target, the given number of times and one after the other. It
// goes the way of a scan, with the same guards, and without the limits over several runs. touch
// says that a person wants a test of the class touches to run, which nobody else can decide.
func Try(ctx context.Context, target string, raw []byte, opts Options, touch bool, times int) (*Trial, []model.Issue, error) {
	test, issues := realtest.Lint(raw)
	if model.HasErrors(issues) {
		return nil, issues, errors.New("the test does not pass its checks, and nothing was asked")
	}
	if realtest.ClassOf(test.Steps) != model.ClassAsks && !touch {
		return nil, issues, errors.New("the test has unusual input for the program with the flaw (class touches). --touch says that you want it to run")
	}
	if times < 1 || times > MaxTrials {
		return nil, issues, fmt.Errorf("a trial asks 1 to %d times", MaxTrials)
	}
	if err := CheckTarget(target); err != nil {
		return nil, issues, err
	}
	if device.Understands(target) || document.Understands(target) {
		return nil, issues, fmt.Errorf("%w: devices and recorded files have no real tests", ErrTarget)
	}
	s := newScanner(nil, opts)
	c := candidate{Loaded: realtest.Loaded{Test: test}}
	for _, f := range test.Flaws {
		c.flaws = append(c.flaws, f.ID)
	}
	slices.Sort(c.flaws)
	tr := &model.TargetReport{Target: target}
	var way func() *place
	lost := func() error { return nil }
	if isHTTP(target) {
		way = func() *place { return s.webPlace(ctx, target) }
	} else {
		t, err := s.open(ctx, target, nil)
		if err != nil {
			return nil, issues, err
		}
		defer t.Close()
		defer context.AfterFunc(ctx, func() { t.Close() })()
		if !t.Live() {
			return nil, issues, fmt.Errorf("%w: nothing runs there that could be asked", ErrTarget)
		}
		facts := &model.Facts{Target: &model.TargetInfo{ID: t.ID(), Transport: t.Kind()}}
		way = func() *place { return s.hostPlace(t, tr, facts) }
		if l, ok := t.(interface{ Lost() error }); ok {
			lost = l.Lost
		}
	}
	out := &Trial{Runs: map[model.TryResult]int{}}
	var sent, received []int64
	var took []float64
	for range times {
		if err := errors.Join(lost(), ctx.Err()); err != nil {
			return out, issues, err
		}
		p := way()
		p.runner.Ledger, p.runner.Rest = nil, -1
		t := model.Tried{Test: c.ID, Version: c.Version, Title: c.Title, Door: c.Door, Class: c.Class, Result: model.TryNotChecked, Flaws: c.flaws, Exchange: []model.Exchange{}}
		began := time.Now()
		if c.At.Place == realtest.PlaceMachine && p.kernel != "" {
			t.Reason = p.kernel
		} else {
			s.try(ctx, c, p, &t)
		}
		took = append(took, math.Round(float64(time.Since(began).Microseconds())/10)/100)
		used := p.runner.Used()
		out.Last = t
		out.Runs[t.Result]++
		out.Connections, out.Commands = max(out.Connections, used.Connections), max(out.Commands, used.Commands)
		sent, received = append(sent, used.Sent), append(received, used.Received)
	}
	slices.Sort(took)
	slices.Sort(sent)
	slices.Sort(received)
	out.MedianMS, out.SentBytes, out.ReceivedBytes = took[len(took)/2], sent[len(sent)/2], received[len(received)/2]
	return out, issues, nil
}
