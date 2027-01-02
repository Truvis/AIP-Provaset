package core

import (
	"slices"
	"strings"
	"testing"
)

// A machine whose flaws nobody has rated yet was the last one in "Most at risk", below a machine
// with one thing of a low rating. Nobody knows how bad they are, so they stand behind High.
func TestTheOrderOfMachinesAtRisk(t *testing.T) {
	type row struct {
		name string
		MachineVulns
	}
	of := func(name string, c SeverityCounts) row {
		return row{name, MachineVulns{Severities: c}}
	}
	list := []row{
		of("nothing", SeverityCounts{}), of("info", SeverityCounts{Info: 4}), of("low", SeverityCounts{Low: 9}), of("medium", SeverityCounts{Medium: 2}), of("not rated", SeverityCounts{NotRated: 1}),
		of("high", SeverityCounts{High: 1}), of("critical", SeverityCounts{Critical: 1}), of("high and not rated", SeverityCounts{High: 1, NotRated: 1}),
	}
	slices.SortStableFunc(list, func(a, b row) int { return worseFirst(a.MachineVulns, b.MachineVulns) })
	var got []string
	for _, r := range list {
		got = append(got, r.name)
	}
	if want := "critical, high and not rated, high, not rated, medium, low, info, nothing"; strings.Join(got, ", ") != want {
		t.Errorf("%s, want %s", strings.Join(got, ", "), want)
	}
}
