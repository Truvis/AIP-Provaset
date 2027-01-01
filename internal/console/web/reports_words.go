package web

import (
	"strings"
	"time"

	"provaset/internal/console/core"
)

// Words of the reports that several pages share.

// formatOrder is the order in which a page names formats.
var formatOrder = []core.ReportFormat{core.FormatPDF, core.FormatDOCX, core.FormatPPTX, core.FormatXLSX, core.FormatHTML, core.FormatCSV, core.FormatText, core.FormatMarkdown, core.FormatJSON, core.FormatZIP}

// sorted puts formats into the order of the pages.
func sortedFormats(list []core.ReportFormat) []core.ReportFormat {
	var out []core.ReportFormat
	for _, f := range formatOrder {
		for _, x := range list {
			if x == f {
				out = append(out, f)
			}
		}
	}
	return out
}

// fileSize writes a size: 58 KB, 1.4 MB.
func fileSize(n int64) string {
	switch {
	case n < 1<<10:
		return num(n) + " bytes"
	case n < 1<<20:
		return num((n+512)>>10) + " KB"
	}
	unit, shift := " MB", 20
	if n >= 1<<30 {
		unit, shift = " GB", 30
	}
	tenths := (n*10 + 1<<(shift-1)) >> shift
	return num(tenths/10) + "." + num(tenths%10) + unit
}

// lastDay is the last day of a period whose end is not part of it.
func lastDay(to time.Time) time.Time { return to.Add(-time.Nanosecond) }

// longPeriod is the same for a sentence with the year.
func longPeriod(r core.Report) string {
	if r.From.IsZero() || r.To.IsZero() {
		at := r.AsOf
		if at.IsZero() {
			at = r.CreatedAt
		}
		return "State of " + longDay(at) + ", " + at.UTC().Format("15:04") + " UTC"
	}
	from, to := r.From.UTC(), lastDay(r.To).UTC()
	if from.Year() == to.Year() {
		return from.Format("2 January") + " to " + longDay(to)
	}
	return longDay(from) + " to " + longDay(to)
}

// periodText says what time a definition asks for.
func periodText(p core.ReportPeriod) string {
	switch p.Kind {
	case core.PeriodDays:
		return "Last " + count(p.Days, "day", "days")
	case core.PeriodPreviousMonth:
		return "The month before"
	case core.PeriodPreviousQuarter:
		return "The quarter before"
	case core.PeriodSinceLastRun:
		return "Since the last run"
	case core.PeriodDates:
		return isoDate(p.From) + " to " + isoDate(lastDay(p.To))
	case core.PeriodScans:
		return "Between two scans"
	}
	return "The state of the moment"
}

// cadenceText says when something is repeated: "Every Monday, 07:30 Berlin".
func cadenceText(c core.Cadence) string {
	at := ", " + timeText(core.TimeOfDay{Hour: c.Hour, Minute: c.Minute}) + " " + cityOf(c.Zone)
	switch c.Kind {
	case core.CadenceHours:
		return "Every " + count(c.Hours, "hour", "hours")
	case core.CadenceDaily:
		return "Every day" + at
	case core.CadenceWeekly:
		var names []string
		for _, d := range c.Weekdays {
			names = append(names, d.String())
		}
		return "Every " + andMore(names, 7) + at
	case core.CadenceMonthly:
		switch c.Day {
		case 1:
			return "First day of each month" + at
		case core.LastDay:
			return "Last day of each month" + at
		}
		return "Day " + itoa(c.Day) + " of each month" + at
	case core.CadenceMonthlyWeekday:
		which := map[int]string{1: "first", 2: "second", 3: "third", 4: "fourth", core.LastDay: "last"}[c.Week]
		if len(c.Weekdays) == 0 {
			return "Every month" + at
		}
		return "The " + which + " " + c.Weekdays[0].String() + " of the month" + at
	case core.CadenceQuarterly:
		if c.Day == 1 {
			return "First day of each quarter" + at
		}
		return "Every quarter, " + dayText(c.Day) + at
	}
	return "At a time"
}

// cityOf is the last part of a time zone, which is what people call it.
func cityOf(zone string) string {
	if i := strings.LastIndexByte(zone, '/'); i >= 0 {
		zone = zone[i+1:]
	}
	return core.Visible(strings.ReplaceAll(zone, "_", " "), 60)
}

func dayText(d int) string {
	if d == core.LastDay {
		return "last day"
	}
	return "day " + itoa(d)
}

// lowerFirst is for a text in the middle of a sentence.
func lowerFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToLower(s[:1]) + s[1:]
}
