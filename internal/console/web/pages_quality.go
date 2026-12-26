package web

import (
	"cmp"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"provaset/internal/console/core"
)

// Detections, Quality: which of the detections that were studied one by one had
// no answer, are called wrong, or were read by no person. It is for the people
// who write them, and for whoever wants to know how far to trust a number.

// qualityPage is the data of pages/quality.html.
type qualityPage struct {
	Lead     string
	Rows     []qualityRow
	Empty    *Empty
	Versions []whenRow
	// Failed is a sentence about the last scan, "" when no detection failed.
	Failed, FailedHref string
}

type qualityRow struct {
	detectionLine
	Runs            string
	Unknown, Alarms int
}

func (s *Server) quality(w http.ResponseWriter, r *Request) error {
	ctx, p, services := r.Context(), r.Principal, s.opts.Services
	own, err := everyPage(ctx, shortList, func(pg core.Page) (core.List[core.DetectionRow], error) {
		return services.Content.Detections(ctx, p, core.DetectionFilter{Origin: core.OriginDetection}, pg)
	})
	if err != nil {
		return err
	}
	unknown := map[string]int{}
	groups, err := services.Groups.Findings(ctx, p, core.GroupQuery{By: core.ByDetection, Open: []string{}, Numbers: true, Filter: core.FindingFilter{States: openStates()[:1], Verdicts: openVerdicts, Origin: core.OriginDetection}}, core.Page{Limit: core.MaxPageSize})
	if err != nil {
		return err
	}
	for _, g := range groups.Items {
		unknown[g.Key] = g.Findings
	}
	start, err := services.Start.Page(ctx, p, core.StartQuery{View: core.StartSecurity, Blocks: []core.BlockID{core.BlockContent}})
	if err != nil {
		return err
	}
	alarms, page := map[string]int{}, qualityPage{}
	failed := 0
	for _, b := range start.Blocks {
		if b.Content == nil {
			continue
		}
		for _, x := range b.Content.FalseAlarms {
			alarms[x.DetectionID] = x.N
		}
		if failed = b.Content.FailedDetections; failed > 0 {
			page.Failed = plural(failed, "1 detection", "%s detections") + " failed on " + count(b.Content.FailedMachines, "machine", "machines") + " in the last scan, so the answers there are missing."
			if core.ValidID(b.Content.ScanID) {
				page.FailedHref = "/scans/" + b.Content.ScanID
			}
		}
	}
	unread := 0
	for _, d := range own {
		row := qualityRow{detectionLine: newDetectionLine(d, ""), Unknown: unknown[d.ID], Alarms: alarms[d.ID], Runs: "/detections/" + url.PathEscape(d.ID) + "/runs"}
		if !d.Reviewed {
			unread++
		}
		if row.Unknown > 0 || row.Alarms > 0 || !d.Reviewed {
			page.Rows = append(page.Rows, row)
		}
	}
	slices.SortStableFunc(page.Rows, func(a, b qualityRow) int {
		return cmp.Or(b.Alarms-a.Alarms, b.Unknown-a.Unknown, strings.Compare(b.ID, a.ID))
	})
	open := 0
	for _, x := range page.Rows {
		open += btoi(x.Unknown > 0)
	}
	var parts []string
	if failed > 0 {
		parts = append(parts, plural(failed, "one detection failed on some machines", "%s detections failed on some machines"))
	}
	if open > 0 {
		parts = append(parts, plural(open, "one had no clear answer everywhere", "%s had no clear answer everywhere"))
	}
	if unread > 0 {
		parts = append(parts, plural(unread, "one was read by no person yet", "%s were read by no person yet"))
	}
	page.Lead = "Of " + count(len(own), "detection that was", "detections that were") + " studied one by one, " + joinAnd(parts) + "."
	if len(parts) == 0 {
		page.Lead = "Each of the " + num(len(own)) + " detections that were studied one by one had an answer everywhere, and a person has read it."
	}
	if len(own) == 0 {
		page.Lead = "This content has no detection that was studied on its own."
	}
	if len(page.Rows) == 0 {
		page.Empty = &Empty{Icon: "detections", Head: "No detection needs a look", Text: "None had an open answer, none is called a false alarm, and none waits for a reader."}
	}

	versions, err := services.Content.Versions(ctx, p, core.Page{Limit: 4})
	if err != nil {
		return err
	}
	for _, v := range versions.Items {
		x := newVersionRow(v)
		row := whenRow{When: day(r.Now, v.ActivatedAt), Icon: "detections", Text: "Content " + strconv.FormatInt(v.Version, 10), Sub: "The first version that this console used"}
		if v.Compared {
			switch {
			case v.AddedN > 0 && v.ChangedN > 0:
				row.Sub = plural(v.AddedN, "1 detection new", "%s detections new") + ", " + num(v.ChangedN) + " changed. " + x.Did + "."
			case v.AddedN > 0:
				row.Sub = plural(v.AddedN, "1 detection new", "%s detections new") + ". " + x.Did + "."
			case v.ChangedN > 0:
				row.Sub = plural(v.ChangedN, "1 detection changed", "%s detections changed") + ". " + x.Did + "."
			default:
				row.Sub = x.Did + "."
			}
		}
		if v.Opened > 0 {
			row.Tone = "u"
		}
		page.Versions = append(page.Versions, row)
	}
	return s.Render(w, r, http.StatusOK, "quality", "Quality of the detections", page)
}
