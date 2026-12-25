package metrics

import (
	"math"
	"testing"
)

func near(a, b float64) bool { return math.Abs(a-b) < 0.0005 }

// The published example of docs/research/reporting.md section 5: 1,000 at
// risk, 10 closed on day 0, 27 on day 1 give 0.990 and 0.963.
func TestSurvivalAgainstThePublishedNumbers(t *testing.T) {
	var cs []Case
	for i := range 1000 {
		c := Case{Days: 100}
		switch {
		case i < 10:
			c = Case{Days: 0, Closed: true}
		case i < 37:
			c = Case{Days: 1, Closed: true}
		}
		cs = append(cs, c)
	}
	s := Survival(cs)
	if !s.Enough || len(s.Steps) != 2 || !near(s.Steps[0].Open, 0.990) || !near(s.Steps[1].Open, 0.963) {
		t.Fatalf("got %+v, want 0.990 and 0.963", s)
	}
	if got := s.ClosedAfter(30); !near(got, 0.037) {
		t.Errorf("after 30 days %.4f are closed, want 0.037", got)
	}
	if _, ok := s.Half(); ok {
		t.Error("half is not closed, and the estimate says it is")
	}
}

// Open findings count in: the median of the closed ones alone is far lower.
func TestOpenFindingsCountIn(t *testing.T) {
	var cs []Case
	for i := range 40 { // 20 closed after 1 to 20 days, 20 still open after 60
		if i < 20 {
			cs = append(cs, Case{Days: float64(i + 1), Closed: true})
		} else {
			cs = append(cs, Case{Days: 60})
		}
	}
	s := Survival(cs)
	half, ok := s.Half()
	if !ok || half != 20 {
		t.Errorf("half closed after %v days (%v), want 20", half, ok)
	}
	if m := Percentile([]float64{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20}, 50); m >= half {
		t.Errorf("the median of the closed ones is %v and not lower than %v", m, half)
	}
}

// A finding that left without a fix, or whose risk was accepted, leaves the
// count without being closed.
func TestLeftWithoutAFixIsNotClosed(t *testing.T) {
	var cs []Case
	for range 30 {
		cs = append(cs, Case{Days: 5}, Case{Days: 10, Closed: true})
	}
	s := Survival(cs)
	if len(s.Steps) != 1 || s.Steps[0].AtRisk != 30 || s.Steps[0].Open != 0 {
		t.Errorf("got %+v", s.Steps)
	}
}

// A finding that was 50 days old when the period began says nothing about the
// first 50 days: without that rule old findings make every period look slow.
func TestDelayedEntry(t *testing.T) {
	var with, without []Case
	for i := range 40 {
		c := Case{Days: 10, Closed: true}
		if i%2 == 0 {
			c.Days, c.Closed = 20, false
		}
		with, without = append(with, c), append(without, c)
	}
	for range 100 {
		with = append(with, Case{Entry: 50, Days: 55})
	}
	a, b := Survival(with), Survival(without)
	if !near(a.At(10), b.At(10)) || !near(b.At(10), 0.5) {
		t.Errorf("open after 10 days: %v with old findings, %v without", a.At(10), b.At(10))
	}
}

func TestFewCasesGiveNoEstimate(t *testing.T) {
	var cs []Case
	for range MinCases - 1 {
		cs = append(cs, Case{Days: 3, Closed: true})
	}
	if s := Survival(cs); s.Enough || len(s.Steps) > 0 {
		t.Errorf("%d cases gave an estimate: %+v", len(cs), s)
	}
	cs = append(cs, Case{Days: 3, Closed: true})
	if s := Survival(cs); !s.Enough {
		t.Errorf("%d cases gave no estimate", len(cs))
	}
}

// One finding alone at an early age must not decide the whole curve.
func TestSmallGroupsEndTheEstimate(t *testing.T) {
	cs := []Case{{Days: 2, Closed: true}}
	for range 30 {
		cs = append(cs, Case{Entry: 40, Days: 60, Closed: true})
	}
	if s := Survival(cs); s.Enough {
		t.Errorf("one early finding gave the estimate %+v", s)
	}
	// At the end of the line it only cuts it.
	cs = nil
	for i := range 30 {
		cs = append(cs, Case{Days: float64(i + 1), Closed: true})
	}
	s := Survival(cs)
	if !s.Enough || s.Steps[len(s.Steps)-1].AtRisk < MinAtRisk || s.Until >= 30 {
		t.Errorf("got %+v", s)
	}
}

func TestPercentile(t *testing.T) {
	for _, tc := range []struct {
		in   []float64
		p    float64
		want float64
	}{
		{nil, 50, 0}, {[]float64{7}, 90, 7}, {[]float64{3, 1, 2}, 50, 2}, {[]float64{1, 2, 3, 4}, 50, 2.5},
		{[]float64{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}, 90, 9.1},
	} {
		if got := Percentile(tc.in, tc.p); !near(got, tc.want) {
			t.Errorf("Percentile(%v, %v) = %v, want %v", tc.in, tc.p, got, tc.want)
		}
	}
	in := []float64{3, 1, 2}
	Percentile(in, 50)
	if in[0] != 3 {
		t.Error("Percentile changed its input")
	}
}
