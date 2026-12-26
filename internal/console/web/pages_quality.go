package web

import (
	"cmp"
	"context"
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
	// Gaps are the first packages that nothing can be compared with, GapsMore says how
	// many there are besides, and GapsText what the list cannot say.
	Gaps               []core.PackageGap
	GapsMore           int
	GapsHead, GapsText string
	Export, GapsExport *Export
}

type qualityRow struct {
	detectionLine
	Runs                    string
	Failed, Unknown, Alarms int
}

// qualityOf reads the numbers of the detections that were studied one by one, those
// with something to look at first. about is what the content block of the start says.
func (s *Server) qualityOf(ctx context.Context, r *Request) (rows []qualityRow, about *core.ContentBlock, err error) {
	p, services := r.Principal, s.opts.Services
	own, err := everyPage(ctx, shortList, func(pg core.Page) (core.List[core.DetectionRow], error) {
		return services.Content.Detections(ctx, p, core.DetectionFilter{Origin: core.OriginDetection}, pg)
	})
	if err != nil {
		return nil, nil, err
	}
	failed, err := services.Scans.FailedDetections(ctx, p)
	if err != nil {
		return nil, nil, err
	}
	unknown := map[string]int{}
	groups, err := services.Groups.Findings(ctx, p, core.GroupQuery{By: core.ByDetection, Open: []string{}, Numbers: true, Filter: core.FindingFilter{States: openStates()[:1], Verdicts: openVerdicts, Origin: core.OriginDetection}}, core.Page{Limit: core.MaxPageSize})
	if err != nil {
		return nil, nil, err
	}
	for _, g := range groups.Items {
		unknown[g.Key] = g.Findings
	}
	start, err := services.Start.Page(ctx, p, core.StartQuery{View: core.StartSecurity, Blocks: []core.BlockID{core.BlockContent}})
	if err != nil {
		return nil, nil, err
	}
	alarms := map[string]int{}
	for _, b := range start.Blocks {
		if b.Content != nil {
			about = b.Content
			for _, x := range about.FalseAlarms {
				alarms[x.DetectionID] = x.N
			}
		}
	}
	for _, d := range own {
		rows = append(rows, qualityRow{detectionLine: newDetectionLine(d, ""), Failed: failed[d.ID], Unknown: unknown[d.ID], Alarms: alarms[d.ID], Runs: "/detections/" + url.PathEscape(d.ID) + "/runs"})
	}
	slices.SortStableFunc(rows, func(a, b qualityRow) int {
		return cmp.Or(b.Failed-a.Failed, b.Alarms-a.Alarms, b.Unknown-a.Unknown, strings.Compare(b.ID, a.ID))
	})
	return rows, about, nil
}

func (s *Server) quality(w http.ResponseWriter, r *Request) error {
	ctx, p, services := r.Context(), r.Principal, s.opts.Services
	own, about, err := s.qualityOf(ctx, r)
	if err != nil {
		return err
	}
	page := qualityPage{Export: qualityExport("detections", "Every detection with these numbers"), GapsExport: qualityExport("packages", "Every package without data")}
	if about != nil && about.FailedDetections > 0 {
		page.Failed = plural(about.FailedDetections, "1 detection", "%s detections") + " failed on " + count(about.FailedMachines, "machine", "machines") + " in the last scan, so the answers there are missing."
		if core.ValidID(about.ScanID) {
			page.FailedHref = "/scans/" + about.ScanID
		}
	}
	unread, open, failed := 0, 0, 0
	for _, x := range own {
		unread, open, failed = unread+btoi(!x.Reviewed), open+btoi(x.Unknown > 0), failed+btoi(x.Failed > 0)
		if x.Failed > 0 || x.Unknown > 0 || x.Alarms > 0 || !x.Reviewed {
			page.Rows = append(page.Rows, x)
		}
	}
	var parts []string
	if failed > 0 {
		parts = append(parts, plural(failed, "one failed on a machine", "%s failed on some machines"))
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

	gaps, err := services.Machines.WithoutData(ctx, p)
	if err != nil {
		return err
	}
	page.Gaps = gaps.Packages[:min(len(gaps.Packages), 8)]
	page.GapsMore = len(gaps.Packages) - len(page.Gaps)
	page.GapsHead, page.GapsText = "Every package has data to compare with", "Each installed package that was read could be compared."
	if n := len(gaps.Packages); n > 0 {
		page.GapsHead, page.GapsText = "Installed here, and nothing to compare with", "A flaw in one of them is not found. "+count(gaps.Machines, "machine has", "machines have")+" at least one."
	} else if page.GapsExport = nil; gaps.Machines == 0 && gaps.NotAsked > 0 {
		page.GapsHead = "Packages with nothing to compare with"
	}
	if gaps.NotAsked > 0 {
		page.GapsText += " Of " + count(gaps.NotAsked, "more machine", "more machines") + " no package was compared at all, and " + plural(gaps.NotAsked, "it is", "they are") + " not in this list."
	}
	if gaps.Cut > 0 {
		page.GapsText += " " + count(gaps.Cut, "machine has", "machines have") + " more than " + num(core.MaxNotChecked) + " of them, and the list of a machine ends there."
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

func qualityExport(list, what string) *Export {
	file := func(format string) string {
		return address("/detections/quality/export", url.Values{"list": {list}, "format": {format}})
	}
	return &Export{What: what, Links: []Segment{{Text: "CSV", Href: file("csv")}, {Text: "Excel", Href: file("xlsx")}, {Text: "JSON", Href: file("json")}}}
}

// qualityFile writes one of the two lists of the page as a file: the detections with
// their numbers, or the packages that nothing can be compared with.
func (s *Server) qualityFile(w http.ResponseWriter, r *Request) error {
	format, q, err := exportQuery(r)
	if err != nil {
		return err
	}
	for name := range q {
		if name != "list" {
			return core.Invalidf(name, "This list has no filter %q.", core.Visible(name, 40))
		}
	}
	switch list := q.Get("list"); list {
	case "detections":
		return exportList(s, w, r, exportFile[qualityRow]{name: "quality", sheet: "Detections", format: format, action: core.ActionContentExport, filter: "quality",
			columns: []string{"detection", "title", "failed_on", "not_known_on", "false_alarms_30_days", "reviewed_by_a_person", "lab_test"},
			list: func(ctx context.Context, _ core.Page) (core.List[qualityRow], error) {
				rows, _, err := s.qualityOf(ctx, r)
				return core.List[qualityRow]{Items: rows}, err
			},
			row: func(x qualityRow) []any {
				return []any{x.ID, x.Title, x.Failed, x.Unknown, x.Alarms, x.Reviewed, x.Lab}
			}})
	case "packages":
		return exportList(s, w, r, exportFile[core.PackageGap]{name: "packages-without-data", sheet: "Packages", format: format, action: core.ActionContentExport, filter: "packages without data",
			columns: []string{"package", "why", "machines", "first_machines"},
			list: func(ctx context.Context, _ core.Page) (core.List[core.PackageGap], error) {
				gaps, err := s.opts.Services.Machines.WithoutData(ctx, r.Principal)
				return core.List[core.PackageGap]{Items: gaps.Packages}, err
			},
			row: func(x core.PackageGap) []any {
				var names []string
				for _, m := range x.First {
					names = append(names, m.Name)
				}
				return []any{x.Package, x.Reason, x.Machines, strings.Join(names, ", ")}
			}})
	}
	return core.Invalidf("list", "The lists are detections and packages.")
}
