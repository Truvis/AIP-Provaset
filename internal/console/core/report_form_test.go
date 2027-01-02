package core

import (
	"net/url"
	"reflect"
	"testing"
)

// The form gives back the parts that it was filled from, for every starting
// point and for one with every choice.
func TestReportItemsAsAForm(t *testing.T) {
	lists := [][]ReportItem{{}, {
		{Section: "technical.findings", Heading: "Ours", Columns: []string{"machine", "due_at"}, Sort: "due_at", Descending: true, Group: ByOwner, Rows: 20, Detail: DetailFull, NoCharts: true},
		{Section: ReportText, Heading: "a", Text: "b\nc"}, {Section: "changes.resolved", Columns: []string{"title"}}}}
	for _, s := range ReportStarters() {
		lists = append(lists, s.Definition.Items)
	}
	for _, items := range lists {
		got, err := ReportItemsOf(ReportItemValues(items))
		if err != nil || !reflect.DeepEqual(got, items) {
			t.Errorf("%+v became %+v, %v", items, got, err)
		}
	}
	all := ReportItemValues(lists[1])
	for name, change := range map[string]func(v url.Values){
		"a heading is missing":    func(v url.Values) { v["part_heading"] = v["part_heading"][1:] },
		"a column of part 7":      func(v url.Values) { v.Add("part_columns", "7 title") },
		"a column of no part":     func(v url.Values) { v.Add("part_columns", "title") },
		"rows that are no number": func(v url.Values) { v["part_rows"][1] = "many" },
	} {
		v := url.Values{}
		for k, x := range all {
			v[k] = append([]string{}, x...)
		}
		change(v)
		if _, err := ReportItemsOf(v); AsError(err) == nil || AsError(err).Code != CodeInvalid {
			t.Errorf("%s: %v", name, err)
		}
	}
	picks := ReportPicks{Findings: []string{"a"}, Updates: []string{"b", "c"}}
	if got := ReportPicksOf(picks.Values()); !reflect.DeepEqual(got, picks) {
		t.Errorf("the picks became %+v", got)
	}
}

func TestMoveReportItems(t *testing.T) {
	names := func(list []ReportItem) (out string) {
		for _, x := range list {
			out += x.Heading
		}
		return out
	}
	start := []ReportItem{{Section: "text", Heading: "a"}, {Section: "text", Heading: "b"}, {Section: "text", Heading: "c"}}
	for do, want := range map[string]string{"up 1": "bac", "up 0": "abc", "down 1": "acb", "down 2": "abc", "remove 1": "ac", "update": "abc"} {
		got, moved, err := MoveReportItems(start, do, "")
		if names(got) != want || !moved || err != nil {
			t.Errorf("%s: %s, %v %v", do, names(got), moved, err)
		}
	}
	if names(start) != "abc" {
		t.Error("the parts that were given have changed")
	}
	if got, moved, err := MoveReportItems(start, "add", "executive.answer"); len(got) != 4 || !moved || err != nil {
		t.Errorf("add: %d parts, %v", len(got), err)
	}
	for _, do := range []string{"up 3", "down x", "remove", "add"} {
		if _, moved, err := MoveReportItems(start, do, "nope"); !moved || AsError(err) == nil {
			t.Errorf("%s: %v %v", do, moved, err)
		}
	}
	if _, moved, err := MoveReportItems(start, "create", ""); moved || err != nil {
		t.Errorf("another button: %v %v", moved, err)
	}
}
