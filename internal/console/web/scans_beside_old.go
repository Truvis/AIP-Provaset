package web

import (
	"context"
	"net/http"
	"strconv"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// What old pages of other areas still call: the list of the logs in the settings, the old list
// of what cannot be read, and the files of the reports. It goes with them.

// logBlock are the lines of a stage.
type logBlock struct {
	ID, Title, Sub string
	Lines          []LogLine
}

// allLogDays is the period of "all that is kept".
const allLogDays = 400

// inSeconds is the same for the length of a run or of a stage.
func inSeconds(ms int64) string {
	switch {
	case ms < 100:
		return strconv.FormatFloat(float64(ms)/1000, 'f', 2, 64) + " s"
	case ms < 10_000:
		return oneDecimal(float64(ms)/1000) + " s"
	}
	return duration(time.Duration(ms) * time.Millisecond)
}

// runHref is the log of a run.
func runHref(x core.RunLog) string {
	if x.ScanID == "" {
		return "/logs/" + x.ID
	}
	return "/scans/" + x.ScanID + "/machines/" + itoa(x.Position) + "/log"
}

// runResult says how a run came out, in a few words.
func runResult(x core.RunLog) Mark {
	switch {
	case x.Running:
		return Mark{Text: "Runs now", Icon: "wait", Kind: "quiet"}
	case x.Result == core.LogCancelled:
		return Mark{Text: "Cancelled", Icon: "more", Kind: "quiet"}
	case x.Result == core.LogFailed && x.Kind == core.LogContent:
		return Mark{Text: "No content came", Icon: "alert", Kind: "attend"}
	case x.Result == core.LogFailed:
		title, _ := core.LogCauseTitle(x.Cause)
		return Mark{Text: title, Icon: "alert", Kind: "attend"}
	case x.Cause == core.CauseDetection:
		return Mark{Text: "A detection failed", Icon: "alert", Kind: "attend"}
	case x.Result == core.LogPart:
		for _, y := range x.Stages {
			if y.Stage == model.StageRead && y.Problems > 0 {
				return Mark{Text: count(y.Problems, "part", "parts") + " not read", Icon: "no-read", Kind: "attend"}
			}
		}
		return Mark{Text: "Not everything compared", Icon: "no-read", Kind: "attend"}
	case x.Unclear > 0:
		return Mark{Text: count(x.Unclear, "answer", "answers") + " not known", Icon: "question", Kind: "attend"}
	}
	return Mark{Text: "Everything read", Icon: "check"}
}

// logKindIcons are the icons of the kinds of runs.
var logKindIcons = map[core.LogKind]string{core.LogSSH: "terminal", core.LogWeb: "globe", core.LogAccess: "key", core.LogRootfs: "box", core.LogDiscovery: "search", core.LogContent: "detections"}

// nextFor is the step that a person can take, for somebody who may take it.
func nextFor(p core.Principal, x core.MachineIssue) Segment {
	out := Segment{Text: core.NextStepLabel(x.Trouble), Href: nextStepHref(x)}
	if x.Trouble == core.TroubleKeyWaits && p.Roles.Has(core.RoleOperator) {
		out.Href = "/machines/new?machine=" + x.Machine.ID
	}
	if !p.Roles.Has(core.RoleOperator) {
		out = Segment{Text: "See its access", Href: machineHref(x.Machine.ID) + "/access"}
	}
	return out
}

func (s *Server) scanExport(w http.ResponseWriter, r *Request) error {
	q := r.URL.Query()
	delete(q, "format")
	f, err := core.ParseScanFilter(q, core.PageParameters()...)
	if err != nil {
		return err
	}
	return s.export(w, r, "scans", func(opts core.ExportOptions, out *lazyFile) error {
		_, err := s.opts.Services.Scans.Export(r.Context(), r.Principal, f, opts, out)
		return err
	})
}

// scanMachineExport writes the machines of a list as a file.
func (s *Server) scanMachineExport(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	format, query, err := exportQuery(r)
	if err != nil {
		return err
	}
	f, err := core.ParseTargetFilter(query, "show", "in", "news")
	if err != nil {
		return err
	}
	x, err := s.opts.Services.Scans.Get(r.Context(), r.Principal, id)
	if err != nil {
		return err
	}
	columns := []string{"machine", "machine_id", "os", "owner", "state", "cause", "exposed", "exposed_by_version", "other_open", "exposed_used_in_attacks", "exposed_by_version_used_in_attacks", "exposed_before", "exposed_by_version_before", "opened", "closed", "facts_not_read", "started_at", "took_ms"}
	return exportList(s, w, r, exportFile[core.ScanTarget]{name: "machines-of-scan", sheet: "Machines", format: format, action: core.ActionScanExportMachines, filter: "scan=" + x.ID + "&" + core.EncodeTargetFilter(f).Encode(), columns: columns,
		list: func(ctx context.Context, p core.Page) (core.List[core.ScanTarget], error) {
			return s.opts.Services.Scans.Machines(ctx, r.Principal, id, f, p)
		},
		row: func(t core.ScanTarget) []any {
			// An empty cell is not measured, and never zero.
			counted := func(checked bool, n int) any {
				if checked {
					return n
				}
				return nil
			}
			two := func(c *core.ExposedCounts) (exposed, byVersion any) {
				if c == nil {
					return nil, nil
				}
				return c.Exposed, c.ByVersion
			}
			good := t.State == core.TargetCompleted
			used, usedByVersion := two(t.Used)
			was, wasByVersion := two(t.Was)
			var took any
			if !t.StartedAt.IsZero() && !t.FinishedAt.Before(t.StartedAt) {
				took = int(t.FinishedAt.Sub(t.StartedAt).Milliseconds())
			}
			return []any{t.Machine.Name, t.Machine.ID, t.OS, t.Owner, string(t.State), string(t.ErrorKind), counted(good, t.Counts.Exposed-t.ByVersion), counted(good, t.ByVersion), counted(good, otherOpen(t)), used, usedByVersion, was, wasByVersion,
				counted(good, t.Opened), counted(good, t.Closed), counted(good, t.UnknownFacts), t.StartedAt, took}
		}})
}

func otherOpen(t core.ScanTarget) int {
	return t.Counts.Potential + t.Counts.AffectedExposureUnknown + t.Counts.AffectedNotExposed + t.Counts.VersionUnknown
}

// logLevelSet makes the next scans of a machine write everything down, or ends it.
func (s *Server) logLevelSet(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	hours := number(form.Get("hours"), 0, 24)
	watch, err := s.opts.Services.Logs.Everything(r.Context(), r.Principal, id, hours)
	if err != nil {
		return err
	}
	name := core.Visible(watch.Machine.Name, 100)
	if hours == 0 {
		return s.Done(w, r, "/machines/"+id, Flash{Lead: "The logs of " + name + " are as usual again"})
	}
	return s.Done(w, r, "/machines/"+id, Flash{Lead: "The logs of " + name + " have every line until " + whenIn(r.Now, watch.Until)})
}
