package core

import (
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// The parts of a custom report as the fields of a form. Like the filters of the
// lists they live in url.Values, and these functions are the one place that
// knows the names, so a page, a script and a test cannot use different ones.
//
// The fields part, part_heading, part_text, part_sort, part_group, part_rows,
// part_detail and part_charts have one entry for each part, in the same order.
// part_sort is a column, with "-" in front for the highest first. part_rows is a
// number or empty. part_charts is "on" or "off". part_columns has the ticked
// columns of all parts: the place of the part, counted from 0, a space and the
// name of the column.
var reportItemFields = []string{"part", "part_heading", "part_text", "part_sort", "part_group", "part_rows", "part_detail", "part_charts"}

// ReportItemsOf reads the parts of a form.
func ReportItemsOf(v url.Values) ([]ReportItem, error) {
	n := len(v["part"])
	for _, name := range reportItemFields {
		if len(v[name]) != n {
			// The second heading would stand over the third part.
			return nil, Invalidf("items", "The form does not have every field for each part. Load the page again.")
		}
	}
	var problems Problems
	out := make([]ReportItem, n)
	for i := range out {
		sort, down := strings.CutPrefix(v["part_sort"][i], "-")
		rows := 0
		if s := strings.TrimSpace(v["part_rows"][i]); s != "" {
			var err error
			if rows, err = strconv.Atoi(s); err != nil {
				problems.Addf("items."+strconv.Itoa(i)+".rows", "Write a whole number.")
			}
		}
		out[i] = ReportItem{Section: v["part"][i], Heading: strings.TrimSpace(v["part_heading"][i]), Text: strings.TrimSpace(v["part_text"][i]), Sort: sort, Descending: down,
			Group: ReportGrouping(v["part_group"][i]), Rows: rows, Detail: ReportDetail(v["part_detail"][i]), NoCharts: v["part_charts"][i] == "off"}
	}
	for _, x := range v["part_columns"] {
		place, column, _ := strings.Cut(x, " ")
		i, err := strconv.Atoi(place)
		if err != nil || i < 0 || i >= n {
			problems.Addf("items", "A column belongs to no part. Load the page again.")
			continue
		}
		out[i].Columns = append(out[i].Columns, column)
	}
	return out, problems.Err()
}

// ReportItemValues writes parts as the fields of a form.
func ReportItemValues(items []ReportItem) url.Values {
	v := url.Values{"part_columns": {}}
	for _, name := range reportItemFields {
		v[name] = []string{}
	}
	for i, x := range items {
		sort, rows, charts := x.Sort, "", "on"
		if x.Descending {
			sort = "-" + sort
		}
		if x.Rows != 0 {
			rows = strconv.Itoa(x.Rows)
		}
		if x.NoCharts {
			charts = "off"
		}
		for k, s := range []string{x.Section, x.Heading, x.Text, sort, string(x.Group), rows, string(x.Detail), charts} {
			v.Add(reportItemFields[k], s)
		}
		for _, c := range x.Columns {
			v.Add("part_columns", strconv.Itoa(i)+" "+c)
		}
	}
	return v
}

// MoveReportItems does what a button of the form asks for: "add" puts the
// section add at the end, "up 2", "down 2" and "remove 2" move a part or take it
// away, and "update" changes nothing. moved is false for every other button.
func MoveReportItems(items []ReportItem, do, add string) (out []ReportItem, moved bool, err error) {
	what, place, _ := strings.Cut(do, " ")
	if !slices.Contains([]string{"add", "up", "down", "remove", "update"}, what) {
		return items, false, nil
	}
	out = slices.Clone(items)
	i := -1
	if what == "up" || what == "down" || what == "remove" {
		if i, err = strconv.Atoi(place); err != nil || i < 0 || i >= len(out) {
			return items, true, Invalidf("do", "There is no such part. Load the page again.")
		}
	}
	switch what {
	case "add":
		if _, ok := reportParts[add]; !ok && add != ReportText {
			return items, true, Invalidf("add", "Choose a section to add.")
		}
		if len(out) >= MaxReportItems {
			return items, true, Invalidf("add", "A report has at most %d parts.", MaxReportItems)
		}
		out = append(out, ReportItem{Section: add})
	case "up":
		if i > 0 {
			out[i-1], out[i] = out[i], out[i-1]
		}
	case "down":
		if i < len(out)-1 {
			out[i+1], out[i] = out[i], out[i+1]
		}
	case "remove":
		out = slices.Delete(out, i, i+1)
	}
	return out, true, nil
}

// ReportPicksOf reads the picks of a form: pick_findings, pick_machines,
// pick_detections and pick_updates, each repeated for several.
func ReportPicksOf(v url.Values) ReportPicks {
	return ReportPicks{Findings: v["pick_findings"], Machines: v["pick_machines"], Detections: v["pick_detections"], Updates: v["pick_updates"]}
}

// Values writes the picks as the fields of a form.
func (p ReportPicks) Values() url.Values {
	return url.Values{"pick_findings": p.Findings, "pick_machines": p.Machines, "pick_detections": p.Detections, "pick_updates": p.Updates}
}
