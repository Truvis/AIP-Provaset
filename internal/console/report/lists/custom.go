package lists

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/report/frozen"
	"provaset/internal/model"
)

// Rows are the rows of a part of a custom report, by the names of the columns.
// A page and a file are made from the same rows.
type Rows struct {
	Len int
	Row func(i int) map[string]any
}

// ChangeKinds are the kinds of change that a section of the report about
// changes lists.
var ChangeKinds = map[string][]string{
	"new_on_machine":   {frozen.StepNew, frozen.StepFirstScan, frozen.StepReadable},
	"new_by_content":   {frozen.StepContent},
	"reopened":         {frozen.StepReopened},
	"resolved":         {frozen.StepClosed, frozen.StepGone},
	"worse_better":     {frozen.StepVerdict},
	"accepted_changes": {frozen.StepAccepted, frozen.StepFalseAlarm, frozen.StepAcceptEnded},
	"retired":          {frozen.StepRetired, frozen.StepRemoved},
	"not_comparable":   {frozen.ChangeNotComparable},
}

// Of returns the rows of a part, in the order of its type.
func Of(d *frozen.Document, part string) (Rows, bool) {
	kind, name, _ := strings.Cut(part, ".")
	at := func(list []int, row func(i int) map[string]any) Rows {
		return Rows{len(list), func(i int) map[string]any { return row(list[i]) }}
	}
	where := func(n int, keep func(i int) bool) (out []int) {
		for i := range n {
			if keep(i) {
				out = append(out, i)
			}
		}
		return out
	}
	switch part {
	case "technical.findings":
		return Rows{len(d.FindingList), func(i int) map[string]any { return findingRow(d, i) }}, true
	case "technical.machines", "coverage.access":
		return Rows{d.Machines.InScope, func(i int) map[string]any { return coverageRow(d, i) }}, true
	case "executive.not_checked_short":
		return at(where(d.Machines.InScope, func(i int) bool {
			s := d.MachineList[i].State
			return s != frozen.Checked && s != frozen.Off
		}), func(i int) map[string]any { return coverageRow(d, i) }), true
	case "remediation.updates", "remediation.no_fix":
		type place struct{ update, machine int }
		var rows []place
		for i, u := range d.Updates {
			if (u.Fix.Kind == core.FixUpdate) != (name == "updates") {
				continue
			}
			for k := range u.Machines {
				rows = append(rows, place{i, k})
			}
		}
		return Rows{len(rows), func(i int) map[string]any { return updateRow(d, rows[i].update, rows[i].machine) }}, true
	case "targets.overdue", "targets.due_soon":
		list := Dated(d, name == "overdue")
		return Rows{len(list), func(i int) map[string]any { return datedRow(d, list[i]) }}, true
	}
	switch kind {
	case "changes":
		if kinds, ok := ChangeKinds[name]; ok {
			return at(where(len(d.Changes), func(i int) bool { return slices.Contains(kinds, d.Changes[i].Kind) }), func(i int) map[string]any { return changeRow(d, i) }), true
		}
	case "closed":
		if d.Closed == nil {
			return Rows{}, false
		}
		keep := map[string]func(r frozen.ClosedRow) bool{"closed_list": Fixed, "closed_not_fixed": func(r frozen.ClosedRow) bool { return !Fixed(r) }, "reopened_later": func(r frozen.ClosedRow) bool { return !r.Again.IsZero() }}[name]
		if keep != nil {
			return at(where(len(d.Closed.Rows), func(i int) bool { return keep(d.Closed.Rows[i]) }), func(i int) map[string]any { return closedRow(d, d.Closed.Rows[i]) }), true
		}
	case "accepted":
		if d.Accepted == nil {
			return Rows{}, false
		}
		keep := map[string]func(x frozen.Exception) bool{
			"in_force": func(x frozen.Exception) bool { return x.InForce(d.AsOf) }, "ended": func(x frozen.Exception) bool { return !x.InForce(d.AsOf) },
			"ending_soon": func(x frozen.Exception) bool { return x.InForce(d.AsOf) && x.Until.Before(d.AsOf.AddDate(0, 0, 30)) }}[name]
		if keep != nil {
			return at(where(len(d.Accepted.Exceptions), func(i int) bool { return keep(d.Accepted.Exceptions[i]) }), func(i int) map[string]any { return exceptionRow(d, i) }), true
		}
	}
	return Rows{}, false
}

// Dated are the open findings that are late, or due in the next 14 days, by
// their date.
func Dated(d *frozen.Document, late bool) (out []frozen.Finding) {
	from, to := d.AsOf, d.AsOf.AddDate(0, 0, 14)
	if late {
		from, to = time.Time{}, d.AsOf
	}
	for _, f := range d.FindingList {
		if f.State == core.FindingOpen && !f.DueAt.IsZero() && f.DueAt.After(from) && !f.DueAt.After(to) {
			out = append(out, f)
		}
	}
	slices.SortStableFunc(out, func(a, z frozen.Finding) int {
		return cmp.Or(a.DueAt.Compare(z.DueAt), cmp.Compare(d.MachineList[a.Machine].Name, d.MachineList[z.Machine].Name))
	})
	return out
}

// Order returns the places of the rows in the order that a part asks for. The
// order of the type decides between equal ones.
func (r Rows) Order(x core.ReportItem) []int {
	out := make([]int, r.Len)
	for i := range out {
		out[i] = i
	}
	if x.Sort == "" {
		return out
	}
	keys := make([]any, r.Len)
	for i := range keys {
		keys[i] = sortKey(x.Sort, r.Row(i)[x.Sort])
	}
	slices.SortStableFunc(out, func(a, b int) int {
		ka, kb := keys[a], keys[b]
		// What is not known stands at the end, whatever the order.
		if (ka == nil) != (kb == nil) {
			if ka == nil {
				return 1
			}
			return -1
		}
		n := compare(ka, kb)
		if x.Descending {
			return -n
		}
		return n
	})
	return out
}

// sortKey is what a value is sorted by: a priority by its weight and not by its
// letters. It is nil for a value that is not there.
func sortKey(column string, v any) any {
	switch x := v.(type) {
	case string:
		switch {
		case x == "":
			return nil
		case strings.HasPrefix(column, "priority") || column == "severity":
			return model.Level(x).Rank()
		case strings.HasPrefix(column, "verdict") || column == "worst_verdict":
			return core.Urgency(model.Verdict(x), "", false, true)
		case column == "importance":
			return -slices.Index(core.Importances(), core.Importance(x))
		}
		return strings.ToLower(x)
	case time.Time:
		if x.IsZero() {
			return nil
		}
		return x.UnixMilli()
	case bool:
		if x {
			return 1
		}
		return 0
	}
	return v
}

func compare(a, b any) int {
	switch x := a.(type) {
	case int:
		if y, ok := b.(int); ok {
			return cmp.Compare(x, y)
		}
	case int64:
		if y, ok := b.(int64); ok {
			return cmp.Compare(x, y)
		}
	case string:
		if y, ok := b.(string); ok {
			return strings.Compare(x, y)
		}
	}
	return strings.Compare(fmt.Sprint(a), fmt.Sprint(b))
}

// customList is the list of a part for a file: every row, with the columns that
// were chosen, or all of them.
func customList(d *frozen.Document, i int, name string) (List, bool) {
	x := d.Items[i]
	part, ok := core.CustomPartOf(x.Section)
	if !ok || !part.List() {
		return List{}, false
	}
	rows, ok := Of(d, x.Section)
	if !ok {
		rows = Rows{}
	}
	columns := x.Columns
	if len(columns) == 0 {
		columns = part.Columns
	}
	order := rows.Order(x)
	return List{Name: name, Columns: append([]string{"report_id", "as_of"}, columns...), Len: rows.Len, Row: func(i int) []any {
		m := rows.Row(order[i])
		out := []any{d.ID, d.AsOf}
		for _, c := range columns {
			v, ok := m[c]
			if !ok {
				panic("the list " + x.Section + " has no column " + c) // a test goes through all of them
			}
			out = append(out, v)
		}
		return out
	}}, true
}

// Total is the number of rows of all lists of a document.
func Total(d *frozen.Document) (n int) {
	if d.Type != core.ReportCustom {
		if l, ok := Main(d); ok {
			return l.Len
		}
		return 0
	}
	for _, x := range d.Items {
		if r, ok := Of(d, x.Section); ok {
			n += r.Len
		}
	}
	return n
}

// customLists are the sheets of a custom report. Their names are those of the
// parts, cut to what a sheet can have, and each is there once.
func customLists(d *frozen.Document, titles []string) []List {
	var out []List
	used := map[string]bool{"about this report": true}
	for i := range d.Items {
		title := ""
		if i < len(titles) {
			title = titles[i]
		}
		name := sheetName(title, used)
		if l, ok := customList(d, i, name); ok {
			used[strings.ToLower(name)] = true
			out = append(out, l)
		}
	}
	return out
}

func sheetName(title string, used map[string]bool) string {
	name := strings.TrimSpace(strings.Map(func(r rune) rune {
		if strings.ContainsRune(`[]:*?/\'`, r) {
			return ' '
		}
		return r
	}, core.Visible(title, 0)))
	const most = 22 // of 31, because a number can follow twice
	if r := []rune(name); len(r) > most {
		name = string(r[:most])
		if i := strings.LastIndexByte(name, ' '); i > most/2 && r[most] != ' ' {
			name = name[:i] // no half word
		}
		name = strings.TrimSpace(name)
	}
	switch strings.ToLower(name) {
	case "":
		name = "List"
	case "history": // Excel keeps this name for itself and calls the file broken
		name = "History list"
	}
	out := name
	for n := 2; used[strings.ToLower(out)]; n++ {
		out = fmt.Sprintf("%s %d", name, n)
	}
	return out
}
