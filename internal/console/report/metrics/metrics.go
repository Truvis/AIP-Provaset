// Package metrics computes the measures of a report whose naive form misleads
// (docs/research/reporting.md section 5). It knows nothing about findings.
package metrics

import (
	"math"
	"slices"
)

// MinCases is the least number of cases for an estimate. With fewer the
// numbers jump, and a report shows the counts alone.
const MinCases = 20

// MinAtRisk is the least number of findings of an age that a step of the
// estimate may rest on.
const MinAtRisk = 5

// Case is one episode of a finding.
type Case struct {
	// Days is its age when it was closed, or when it was last known to be
	// open.
	Days float64
	// Entry is its age when it came under observation: 0 for one that opened
	// in the period, more for one that was open when the period began. It
	// counts from that age on. Counting it from day 0 would make findings
	// look slow only because the slow ones are those that are left.
	Entry float64
	// Closed is true when the flaw is gone. A finding that is open, accepted,
	// or that left with its machine or detection is not closed: it leaves the
	// count at its age.
	Closed bool
}

// Step is the share that is still open from an age on.
type Step struct {
	Days float64 `json:"days"`
	Open float64 `json:"open"`
	// AtRisk is how many findings of this age were open, Closed how many of
	// them were closed at it.
	AtRisk int `json:"at_risk"`
	Closed int `json:"closed"`
}

// Curve is the product-limit estimate (Kaplan and Meier 1958) with delayed
// entry.
type Curve struct {
	Cases int `json:"cases"`
	// Enough is false when there are too few cases for an estimate. Steps is
	// then empty.
	Enough bool   `json:"enough"`
	Steps  []Step `json:"steps,omitempty"`
	// Until is the age up to which the estimate holds. After it fewer than
	// MinAtRisk findings are left to count.
	Until float64 `json:"until"`
}

// Survival estimates which share of findings is still open after a number of
// days. At each age, S = S * (1 - closed / at risk).
func Survival(cases []Case) Curve {
	c := Curve{Cases: len(cases)}
	if len(cases) < MinCases {
		return c
	}
	entry, exit, closed := make([]float64, 0, len(cases)), make([]float64, 0, len(cases)), []float64{}
	for _, x := range cases {
		entry, exit = append(entry, x.Entry), append(exit, x.Days)
		if x.Closed {
			closed = append(closed, x.Days)
		}
	}
	slices.Sort(entry)
	slices.Sort(exit)
	slices.Sort(closed)
	open := 1.0
	entered, left := 0, 0
	for i := 0; i < len(closed); {
		day := closed[i]
		n := 0
		for ; i < len(closed) && closed[i] == day; i++ {
			n++
		}
		for entered < len(entry) && (entry[entered] < day || entry[entered] == 0) {
			entered++
		}
		for left < len(exit) && exit[left] < day {
			left++
		}
		atRisk := entered - left
		if atRisk < MinAtRisk {
			if len(c.Steps) == 0 {
				// Too few young findings: every later number would rest on them.
				return Curve{Cases: len(cases)}
			}
			c.Enough, c.Until = true, day
			return c
		}
		open *= 1 - float64(n)/float64(atRisk)
		c.Steps = append(c.Steps, Step{Days: day, Open: open, AtRisk: atRisk, Closed: n})
	}
	c.Enough = true
	c.Until = exit[len(exit)-1]
	if k := len(exit) - MinAtRisk; k >= 0 {
		c.Until = max(exit[k], c.last())
	}
	return c
}

func (c Curve) last() float64 {
	if len(c.Steps) == 0 {
		return 0
	}
	return c.Steps[len(c.Steps)-1].Days
}

// At is the share that is still open after a number of days.
func (c Curve) At(days float64) float64 {
	open := 1.0
	for _, s := range c.Steps {
		if s.Days > days {
			break
		}
		open = s.Open
	}
	return open
}

// ClosedAfter is the share that is closed after a number of days.
func (c Curve) ClosedAfter(days float64) float64 { return 1 - c.At(days) }

// Half is the age at which half of all findings are closed. ok is false when
// that was not reached yet, which is a valid answer.
func (c Curve) Half() (days float64, ok bool) {
	for _, s := range c.Steps {
		if s.Open <= 0.5 {
			return s.Days, true
		}
	}
	return 0, false
}

// Percentile returns the value below which p percent of the values lie, with
// a straight line between neighbours. It is 0 for no values.
func Percentile(values []float64, p float64) float64 {
	if len(values) == 0 {
		return 0
	}
	v := slices.Clone(values)
	slices.Sort(v)
	at := p / 100 * float64(len(v)-1)
	i := int(math.Floor(at))
	if i >= len(v)-1 {
		return v[len(v)-1]
	}
	return v[i] + (at-float64(i))*(v[i+1]-v[i])
}

// Median is the middle value.
func Median(values []float64) float64 { return Percentile(values, 50) }
