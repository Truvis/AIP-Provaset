package web

import (
	"context"
	"net/http"
	"net/url"
	"strings"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// The routes for what is known about attacks, and for one flaw with all
// machines (docs/CONSOLE_NEXT.md N11 and N13). The pages are not built yet:
// comingAttackPages has them.

var (
	cveMachineParameters = []string{
		"mark: " + strings.Join(strs(model.WhyMarks()), ", ") + ". Repeat it for several",
		"answer: " + strings.Join(strs(model.WhyAnswers()), ", ") + ". Repeat it for several",
		"state: " + strings.Join(strs(core.CVEStates()), ", ") + ", for machines that have it. Repeat it for several",
		"read: true or false, whether a scan has ever read the machine",
		"owner: an owner of machines",
		"q: a part of the name of a machine",
	}
	cveMachineColumns = []string{"machine", "machine_id", "owner", "system", "answer", "reason", "state", "package", "installed", "fixed_in", "checked_at", "due", "late", "work", "finding_id"}
)

func (s *Server) attackRoutes() []Route {
	return []Route{
		{Method: get, Pattern: "/api/v1/cves/{id}", Access: viewer, Handler: s.answer(s.apiCVE),
			Doc: Doc{Summary: "One CVE: on how many machines it is, for how many nobody knows, what fixes it, and everything that is known about attacks. A CVE that nothing names is no error: every machine is \"not known\" then", Answer: core.CVEPage{}}},
		{Method: get, Pattern: "/api/v1/cves/{id}/machines", Access: viewer, Handler: s.answer(s.apiCVEMachines),
			Doc: Doc{Summary: "Every enabled machine with its answer about a CVE and the reason, those that have it first", Query: parameters(cveMachineParameters, pageParameters), Answer: core.List[core.CVEMachine]{}}},
		{Method: get, Pattern: "/api/v1/cves/{id}/machines/export", Access: viewer, Handler: s.cveMachinesExport,
			Doc: Doc{Summary: "The same as a file", Query: parameters([]string{"format: csv, xlsx or json"}, cveMachineParameters), File: "text/csv"}},
		{Method: get, Pattern: "/api/v1/cves/{id}/attacks", Access: viewer, Handler: s.answer(s.apiAttackRecord),
			Doc: Doc{Summary: "What is known about attacks on a CVE: one of four answers, and who says so, on which day, in which words", Answer: core.AttackRecord{}}},

		{Method: get, Pattern: "/api/v1/attacks", Access: viewer, Handler: s.answer(s.apiAttacks),
			Doc: Doc{Summary: "The lists about attacks with their age, the open findings by answer, the last changes, and the lists that are not used", Answer: core.AttackOverview{}}},
		{Method: get, Pattern: "/api/v1/attacks/changes", Access: viewer, Handler: s.answer(s.apiAttackChanges),
			Doc: Doc{Summary: "What new content changed about attacks on flaws that machines have, the last change first", Query: parameters([]string{"cve: one CVE"}, pageParameters), Answer: core.List[core.AttackChange]{}}},
		{Method: get, Pattern: "/api/v1/attacks/settings", Access: viewer, Handler: s.answer(s.apiAttackSettings), Doc: Doc{Summary: "Whether links to threat reports are shown and count", Answer: core.AttackSettings{}}},
		{Method: post, Pattern: "/api/v1/attacks/settings", Access: admin, Handler: s.answer(s.apiSetAttackSettings), Doc: Doc{Summary: "Set it. The answers of all flaws are made again", Body: core.AttackSettings{}, Answer: core.AttackSettings{}}},

		// Small things that pages of CONSOLE_NEXT.md show beside a list
		// (design/PAGES.md section 10).
		{Method: get, Pattern: "/api/v1/scans/{id}/times", Access: viewer, Handler: s.answer(s.apiScanTimes), Doc: Doc{Summary: "How long the machines of a scan took, and the slowest five", Answer: core.ScanTimes{}}},
		{Method: post, Pattern: "/api/v1/requests/access", Access: operator, Handler: s.answer(s.apiAskAboutAccess),
			Doc: Doc{Summary: "Send each owner the list of the machines that cannot be read in full, with the question until when that is repaired. Who was asked in the last 24 hours is not asked again", Answer: core.AccessAsked{}}},
		{Method: get, Pattern: "/api/v1/about", Access: operator, Handler: s.answer(s.apiAbout), Doc: Doc{Summary: "The version of the console, the disk under its database and the last backup", Answer: core.ConsoleAbout{}}},

		// A file of a page, and the one button that makes a report. No page is
		// needed for them.
		{Method: get, Pattern: "/cve/{id}/export", Access: viewer, Handler: s.cveMachinesExport},
		{Method: post, Pattern: "/cve/{id}/brief", Access: operator, Handler: s.cveBrief},
	}
}

// comingAttackPages is a part of comingRoutes.
func comingAttackPages() []Route {
	return []Route{
		{Method: get, Pattern: "/cve/{id}", Access: viewer},         // ?group= opens a part, ?mark=, ?answer=, ?state=, ?owner=, ?q= the list
		{Method: get, Pattern: "/settings/attacks", Access: viewer}, // the lists, their age, what is not used
		{Method: post, Pattern: "/settings/attacks", Access: admin}, // threat_reports=on
		{Method: get, Pattern: "/attacks/changes", Access: viewer},  // ?cve=
	}
}

func (s *Server) apiCVE(r *Request) (any, error) {
	return s.opts.Services.Attacks.CVE(r.Context(), r.Principal, r.PathValue("id"))
}

func (s *Server) apiAttackRecord(r *Request) (any, error) {
	return s.opts.Services.Attacks.Record(r.Context(), r.Principal, r.PathValue("id"))
}

// CVEMachineFilterOf reads the filter of the machines of a flaw.
func CVEMachineFilterOf(q url.Values) (core.CVEMachineFilter, error) {
	f := core.CVEMachineFilter{Owner: q.Get("owner"), Query: q.Get("q")}
	var problems core.Problems
	f.Marks = chosen(&problems, q, "mark", model.WhyMarks())
	f.Answers = chosen(&problems, q, "answer", model.WhyAnswers())
	f.States = chosen(&problems, q, "state", core.CVEStates())
	switch v := q.Get("read"); v {
	case "":
	case "true", "false":
		read := v == "true"
		f.Read = &read
	default:
		problems.Addf("read", "Read is true or false.")
	}
	return f, problems.Err()
}

// chosen reads the values of a parameter that has a fixed list of them. An empty
// one means all.
func chosen[T ~string](problems *core.Problems, q url.Values, name string, all []T) []T {
	var out []T
	for _, v := range q[name] {
		if v == "" {
			continue
		}
		known := false
		for _, x := range all {
			if string(x) == v {
				out, known = append(out, x), true
			}
		}
		if !known {
			problems.Addf(name, "%s is one of %s.", strings.ToUpper(name[:1])+name[1:], strings.Join(strs(all), ", "))
		}
	}
	return out
}

func (s *Server) apiCVEMachines(r *Request) (any, error) {
	q, err := apiQuery(r, "mark", "answer", "state", "read", "owner", "q")
	if err != nil {
		return nil, err
	}
	f, err := CVEMachineFilterOf(q)
	if err != nil {
		return nil, err
	}
	return s.opts.Services.Attacks.Machines(r.Context(), r.Principal, r.PathValue("id"), f, r.Page())
}

func (s *Server) cveMachinesExport(w http.ResponseWriter, r *Request) error {
	format, q, err := exportQuery(r)
	if err != nil {
		return err
	}
	f, err := CVEMachineFilterOf(q)
	if err != nil {
		return err
	}
	id := strings.ToUpper(r.PathValue("id"))
	if !core.IsCVE(id) {
		return core.NotFoundf("%s is not the number of a flaw. It looks like CVE-2023-46604.", core.Visible(id, 40))
	}
	return exportList(s, w, r, exportFile[core.CVEMachine]{name: "machines-of-" + strings.ToLower(id), sheet: "Machines", format: format, action: core.ActionCVEExport, filter: strings.TrimSuffix("cve="+id+"&"+q.Encode(), "&"), columns: cveMachineColumns,
		list: func(ctx context.Context, p core.Page) (core.List[core.CVEMachine], error) {
			return s.opts.Services.Attacks.Machines(ctx, r.Principal, id, f, p)
		},
		row: func(m core.CVEMachine) []any {
			return []any{m.Machine.Name, m.Machine.ID, m.Owner, m.OS, m.Answer.Title(), m.Reason, string(m.State), m.Package, m.Installed, m.Fixed, m.CheckedAt, m.DueAt, m.Late, string(m.Work), m.FindingID}
		}})
}

func (s *Server) apiScanTimes(r *Request) (any, error) {
	id, err := r.PathID()
	if err != nil {
		return nil, err
	}
	return s.opts.Services.Scans.Times(r.Context(), r.Principal, id)
}

func (s *Server) apiAskAboutAccess(r *Request) (any, error) {
	return s.opts.Services.Requests.AskAboutAccess(r.Context(), r.Principal)
}

func (s *Server) apiAbout(r *Request) (any, error) {
	return s.opts.Services.Dashboard.About(r.Context(), r.Principal)
}

func (s *Server) apiAttacks(r *Request) (any, error) {
	return s.opts.Services.Attacks.Overview(r.Context(), r.Principal)
}

func (s *Server) apiAttackChanges(r *Request) (any, error) {
	q, err := apiQuery(r, "cve")
	if err != nil {
		return nil, err
	}
	return s.opts.Services.Attacks.Changes(r.Context(), r.Principal, q.Get("cve"), r.Page())
}

func (s *Server) apiAttackSettings(r *Request) (any, error) {
	return s.opts.Services.Attacks.Settings(r.Context(), r.Principal)
}

func (s *Server) apiSetAttackSettings(r *Request) (any, error) {
	var in core.AttackSettings
	if err := ReadJSON(r, &in); err != nil {
		return nil, err
	}
	return s.opts.Services.Attacks.SaveSettings(r.Context(), r.Principal, in)
}

// cveBrief makes a threat brief of all machines, or of those of a tag or an
// owner, and goes to the report. The label decides which links it can name.
func (s *Server) cveBrief(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	id := strings.ToUpper(r.PathValue("id"))
	def := core.ReportDefinition{Type: core.ReportBrief, CVE: id, Title: "Threat brief " + core.Visible(id, 40), Formats: []core.ReportFormat{core.FormatPDF, core.FormatHTML}, Handling: form.Get("handling"), BrandID: form.Get("brand")}
	if tag := form.Get("tag"); tag != "" {
		def.Scope.Tags = []string{tag}
	}
	if owner := form.Get("owner"); owner != "" {
		def.Scope.Owners = []string{owner}
	}
	made, err := s.opts.Services.Reports.Create(r.Context(), r.Principal, def)
	if err != nil {
		return err
	}
	return s.Done(w, r, "/reports/"+made[0].ID, Flash{Lead: def.Title + " is being made.", Text: "It stands under Reports, and on the page of the CVE."})
}
