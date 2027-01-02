package web

import (
	"cmp"
	"slices"
	"strings"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// What is open on a machine: the settings, parts and accounts that the flaws of this machine
// need, as the last good scan read them (docs/SPEC.md section 5.6). It stands below what runs,
// because both are what the machine is like, and not what is wrong with it.

// openRow is a condition that flaws of the machine take.
type openRow struct {
	Needs, Read string
	Code        bool
	Flaws       int
	Shut        *ShutStep // what shuts it, and that is proven
	Said        string    // "Open", "Shut" or "Not read"
	Class, Icon string
}

// openHere are these conditions: what is open, with what somebody can shut first, and the
// others. What the scan saw of a program, and what a person has to do, is not among them.
func openHere(list []model.ConditionRead) (open, rest []openRow) {
	list = slices.DeleteFunc(slices.Clone(list), func(c model.ConditionRead) bool {
		return slices.Contains([]string{model.ShapeInUse, model.ShapeCheck, model.ShapeNotSorted, model.ShapePerson, model.ShapeTried}, c.Shape) || c.State == model.ConditionPerson
	})
	slices.SortStableFunc(list, func(a, b model.ConditionRead) int {
		step := func(c model.ConditionRead) int { return btoi(c.ShutBy != "" && c.Proven) }
		return cmp.Or(step(b)-step(a), b.Flaws-a.Flaws, strings.Compare(a.Asks, b.Asks))
	})
	for _, c := range list {
		x := openRow{Needs: core.Visible(strings.TrimSuffix(model.PlainRead(c.Asks), "."), 200), Flaws: c.Flaws}
		x.Read, x.Code = core.ReadText(c.Read)
		switch c.State {
		case model.ConditionThere:
			if x.Said, x.Class, x.Icon = "Open", "y", "c-y"; c.ShutBy != "" && c.Proven {
				x.Shut = newShutStep(c.ShutBy, c.Flaws)
			}
			open = append(open, x)
			continue
		case model.ConditionNotThere:
			x.Said, x.Class, x.Icon = "Not open", "u", "c-u"
		default:
			x.Said, x.Class, x.Icon = "Not read", "q", "c-q"
		}
		rest = append(rest, x)
	}
	// What could not be read stands before what is shut.
	slices.SortStableFunc(rest, func(a, b openRow) int { return btoi(b.Said == "Not read") - btoi(a.Said == "Not read") })
	return open, rest
}
