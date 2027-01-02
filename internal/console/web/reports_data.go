package web

import (
	"bytes"
	"cmp"
	"context"
	"net/http"
	"strings"

	"provaset/internal/console/core"
)

// Every list of the console as a file: CSV, Excel or JSON, for "All data" of the reports. The
// old addresses of the exports lead here, with their filters.

var dataFiles = map[string]struct {
	what   func(*Server) Handler
	path   string // the part of the path that the handler reads, from a parameter
	before string // the address before design A
}{
	"machines":    {func(s *Server) Handler { return s.machineExport }, "", "/machines/export"},
	"findings":    {func(s *Server) Handler { return s.findingExport }, "", "/findings/export"},
	"updates":     {func(s *Server) Handler { return s.fixExport }, "", "/fixes/export"},
	"update":      {func(s *Server) Handler { return s.fixMachineExport }, "key", "/fixes/{key}/export"},
	"exceptions":  {func(s *Server) Handler { return s.exceptionExport }, "", "/exceptions/export"},
	"scans":       {func(s *Server) Handler { return s.scanExport }, "", "/scans/export"},
	"scan":        {func(s *Server) Handler { return s.scanMachineExport }, "id", "/scans/{id}/machines/export"},
	"checks":      {func(s *Server) Handler { return s.detectionExport }, "", "/detections/export"},
	"cve":         {func(s *Server) Handler { return s.cveMachinesExport }, "id", ""},
	"cannot-read": {func(s *Server) Handler { return s.qualityFile }, "", ""},
}

// dataFile sends one list: /reports/data/machines?format=csv&owner=Web. These lists are for
// programs, with the columns that they have always had. "all" has the lists of the report "All
// data" for who cannot make one.
func (s *Server) dataFile(w http.ResponseWriter, r *Request) error {
	if r.PathValue("what") == "all" {
		return s.allData(w, r)
	}
	x, ok := dataFiles[r.PathValue("what")]
	if !ok {
		return core.NotFoundf("There is no such list.")
	}
	if x.path != "" {
		q := r.URL.Query()
		r.SetPathValue(x.path, q.Get(x.path))
		q.Del(x.path)
		r.URL.RawQuery = q.Encode()
	}
	return x.what(s)(w, r)
}

func (s *Server) allData(w http.ResponseWriter, r *Request) error {
	format := core.ReportFormat(cmp.Or(r.URL.Query().Get("format"), string(core.FormatXLSX)))
	s.takeTime(w)
	var b bytes.Buffer
	file, err := s.opts.Services.Reports.AllData(r.Context(), r.Principal, format, &b)
	if err != nil {
		return err
	}
	file.Format = format
	out := &lazyFile{w: w, contentType: file.ContentType(), name: "provaset-" + file.Name}
	if !safeFile(out.name) {
		out.name = "provaset-all-data." + string(format)
	}
	out.start()
	_, err = out.Write(b.Bytes())
	return ignoreWrite(err)
}

// dataMoved leads an old export to the same list. Its filter comes along.
func (s *Server) dataMoved(what string) func(r *Request) (string, error) {
	return func(r *Request) (string, error) {
		q := r.URL.Query()
		if name := dataFiles[what].path; name != "" {
			q.Set(name, r.PathValue(name))
		}
		return address("/reports/data/"+what, q), nil
	}
}

// fixExport streams all updates that a filter leaves.
func (s *Server) fixExport(w http.ResponseWriter, r *Request) error {
	format, query, err := exportQuery(r)
	if err != nil {
		return err
	}
	filter, err := core.ParseFindingFilter(query)
	if err != nil {
		return err
	}
	if len(filter.States) == 0 {
		filter.States = []core.FindingState{core.FindingOpen}
	}
	f := ofUpdates(filter)
	columns := []string{"package", "ecosystem", "platform", "fixed_version", "known_exploited", "attacks", "restart", "restart_programs", "exposed", "exposed_by_version", "machines", "closes", "detections", "priority", "owners", "due_at", "key", "reviewed"}
	return exportList(s, w, r, exportFile[core.FixGroup]{name: "fixes", sheet: "Updates", format: format, action: "finding.export_updates", filter: core.EncodeFindingFilter(filter).Encode(), columns: columns,
		list: func(ctx context.Context, p core.Page) (core.List[core.FixGroup], error) {
			return s.opts.Services.Findings.Fixes(ctx, r.Principal, f, p)
		},
		row: func(g core.FixGroup) []any {
			var owners []string
			for _, o := range g.Owners {
				owners = append(owners, cmp.Or(o.Owner, "no owner")+" "+itoa(o.Machines))
			}
			restart := cmp.Or(g.Restart, &core.Restart{})
			return []any{g.Package, string(g.Ecosystem), g.Platform(), cmp.Or(g.FixedVersion, strings.Join(g.Versions, " ")), g.KEV, string(g.Attacks), string(restart.Kind), strings.Join(restart.Names(), " "), g.Exposed, g.ByVersion, g.Machines, g.Findings, g.Detections, string(g.Priority), strings.Join(owners, ", "), g.DueAt, g.Key, !g.Unread}
		}})
}

// fixMachineExport is the list of the machines that need one update.
func (s *Server) fixMachineExport(w http.ResponseWriter, r *Request) error {
	fix, err := r.PathFix()
	if err != nil {
		return err
	}
	format, query, err := exportQuery(r)
	if err != nil {
		return err
	}
	if len(query) > 0 {
		return core.Invalidf(sortedKeys(query)[0], "The machines of one update have no filter.")
	}
	f := core.FindingFilter{FixKey: fix.Key(), States: []core.FindingState{core.FindingOpen}}
	return exportList(s, w, r, exportFile[core.MachineGroup]{name: "machines-of-update", sheet: "Machines", format: format, action: "finding.export_updates", filter: core.EncodeFindingFilter(f).Encode(),
		columns: []string{"machine", "machine_id", "os", "owner", "worst_verdict", "package", "installed_version", "closes", "due_at", "last_good_scan_at"},
		list: func(ctx context.Context, p core.Page) (core.List[core.MachineGroup], error) {
			return s.opts.Services.Findings.ByMachine(ctx, r.Principal, f, p)
		},
		row: func(g core.MachineGroup) []any {
			w := cmp.Or(g.Worst, &core.Finding{})
			return []any{g.Machine.Name, g.Machine.ID, g.OS, w.Owner, string(w.Shown()), w.Package, w.InstalledVersion, g.Findings, g.DueAt, g.CheckedAt}
		}})
}

// exceptionExport streams the exceptions that a filter leaves.
func (s *Server) exceptionExport(w http.ResponseWriter, r *Request) error {
	format, query, err := exportQuery(r)
	if err != nil {
		return err
	}
	f, err := core.ParseExceptionFilter(query)
	if err != nil {
		return err
	}
	columns := []string{"exception_id", "detection_id", "title", "known_exploited", "kind", "scope", "machine", "tag", "state", "covers", "reason", "fault", "ticket_url", "made_by", "made_at", "expires_at", "extended", "last_reason", "ended_at", "ended_by", "end_reason", "came_back"}
	return exportList(s, w, r, exportFile[core.Exception]{name: "exceptions", sheet: "Exceptions", format: format, action: "exception.export", filter: core.EncodeExceptionFilter(f).Encode(), columns: columns,
		list: func(ctx context.Context, p core.Page) (core.List[core.Exception], error) {
			return s.opts.Services.Exceptions.List(ctx, r.Principal, f, p)
		},
		row: func(x core.Exception) []any {
			machine, last, state := "", "", "ended"
			if x.Machine != nil {
				machine = x.Machine.Name
			}
			if n := len(x.Extensions); n > 0 {
				last = x.Extensions[n-1].Reason
			}
			if x.InForce(r.Now) {
				state = "in_force"
			}
			return []any{x.ID, x.DetectionID, x.Title, x.KEV, string(x.Kind), string(x.Scope), machine, x.Tag, state, x.Findings, x.Reason, string(x.Fault), x.TicketURL, x.CreatedBy.Name, x.CreatedAt, x.ExpiresAt, len(x.Extensions), last, x.EndedAt, x.EndedBy.Name, string(x.EndReason), x.Returned}
		}})
}
