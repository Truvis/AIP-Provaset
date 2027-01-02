package web

import (
	"net/url"

	"provaset/internal/console/core"
)

// LogoMaxBody is the limit for the form of a brand: a logo of 1 MiB and the
// lines of text.
const LogoMaxBody = 1<<20 + 64<<10

// reportRoutes make and hand out reports. Every user may read a finished report and load the
// lists. Service: Reports. What an admin decides about all reports stands with the brands.
func (s *Server) reportRoutes() []Route {
	return []Route{
		// The choice for a new report is in the query, and nothing is stored by looking.
		{Method: get, Pattern: "/reports", Access: viewer, Handler: s.reportList},
		{Method: post, Pattern: "/reports", Access: operator, Handler: s.reportMake},
		{Method: get, Pattern: "/reports/data/{what}", Access: viewer, Handler: s.dataFile}, // each list as a file, ?format=csv
		{Method: get, Pattern: "/reports/{id}", Access: viewer, Handler: s.reportView},
		{Method: get, Pattern: "/reports/{id}/files/{format}", Access: viewer, Handler: s.reportFile},
		{Method: get, Pattern: "/reports/pictures/{id}", Access: viewer, Handler: s.reportPicture}, // the logo on its pages
		{Method: get, Pattern: "/reports/logos/{id}", Access: operator, Handler: s.reportLogo},
		// Keep, delete or make again, by the field "action". An address below /reports/{id}
		// would be ambiguous with /reports/plans/{id}.
		{Method: post, Pattern: "/reports/{id}", Access: operator, Handler: s.reportChange},

		// A choice under a name.
		{Method: post, Pattern: "/reports/templates", Access: operator, Handler: s.templateCreate},
		{Method: get, Pattern: "/reports/templates/new", Access: operator, Handler: s.templateNew},
		{Method: get, Pattern: "/reports/templates/{id}", Access: operator, Handler: s.templateView},
		{Method: post, Pattern: "/reports/templates/{id}", Access: operator, Handler: s.templateChange},
		{Method: post, Pattern: "/reports/templates/{id}/delete", Access: operator, Handler: s.templateDelete},

		// Reports that are sent regularly.
		{Method: post, Pattern: "/reports/plans", Access: operator, Handler: s.planCreate},
		{Method: get, Pattern: "/reports/plans/new", Access: operator, Handler: s.planNew},
		{Method: get, Pattern: "/reports/plans/{id}", Access: operator, Handler: s.planView},
		{Method: post, Pattern: "/reports/plans/{id}", Access: operator, Handler: s.planChange},
		{Method: post, Pattern: "/reports/plans/{id}/run", Access: operator, Handler: s.planRun},
		{Method: post, Pattern: "/reports/plans/{id}/delete", Access: operator, Handler: s.planDelete},

		// How a report looks: Settings, Report brands. The form of an admin posts to
		// /settings/reports.
		{Method: get, Pattern: "/settings/reports/brands", Access: operator, Handler: s.brandList},
		{Method: post, Pattern: "/settings/reports/brands", Access: operator, MaxBody: LogoMaxBody, Handler: s.brandCreate},
		{Method: get, Pattern: "/settings/reports/brands/new", Access: operator, Handler: s.brandNew},
		{Method: get, Pattern: "/settings/reports/brands/{id}", Access: operator, Handler: s.brandView},
		{Method: post, Pattern: "/settings/reports/brands/{id}", Access: operator, MaxBody: LogoMaxBody, Handler: s.brandChange},
		{Method: post, Pattern: "/settings/reports/brands/{id}/delete", Access: operator, Handler: s.brandDelete},
		{Method: get, Pattern: "/settings/reports/brands/logo/{id}", Access: operator, Handler: s.brandLogo},
	}
}

// reportsMoved are the addresses of this area before design A.
func (s *Server) reportsMoved() []Moved {
	return []Moved{
		{From: "/reports/new", Access: operator, Find: s.choiceMoved},
		{From: "/reports/builder", Access: operator, Find: s.choiceMoved},
		{From: "/reports/draft", Access: operator, Find: s.choiceMoved},
		{From: "/reports/basket", Access: operator, To: "/reports"},
		{From: "/reports/templates", Access: operator, To: "/reports"},
		{From: "/reports/plans", Access: operator, To: "/reports#plans"},
		{From: "/settings/reports", Access: operator, To: "/settings/reports/brands"},
		{From: "/reports/brands", Access: operator, To: "/settings/reports/brands"},
		{From: "/reports/brands/new", Access: operator, To: "/settings/reports/brands/new"},
		{From: "/reports/brands/{id}", Access: operator, To: "/settings/reports/brands/{id}"},
		{From: "/reports/brands/logo/{id}", Access: operator, To: "/settings/reports/brands/logo/{id}"},
	}
}

// choiceMoved turns the address of the form of version 1 into a choice of today: the kind, the
// machines, and the report, the plan or the template that it began with.
func (s *Server) choiceMoved(r *Request) (string, error) {
	q, v := r.URL.Query(), url.Values{}
	for from, to := range map[string]string{"template": baseTemplate, "report": baseAgain, "plan": basePlan} {
		if id := q.Get(from); id != "" {
			if to == basePlan {
				return "/reports/plans/" + url.PathEscape(id), nil
			}
			return address("/reports", url.Values{"type": {to + ":" + id}}), nil
		}
	}
	old := core.ReportDefinition{Type: core.ReportType(q.Get("type")), CVE: q.Get("cve")}
	if x := q.Get("machine"); x != "" && len(q["machine"]) == 1 {
		old.Scope.Machines = []string{x}
	}
	if d := old.Modern(); d.Type.Counted() {
		v.Set("type", string(d.Type))
		if d.CVE != "" {
			v.Set("for", d.CVE)
		}
	}
	for from, kind := range map[string]string{"machine": "machine:", "tag": "tag:", "owner": "owner:"} {
		x := q[from]
		if len(x) != 1 || x[0] == "" {
			continue
		}
		if from == "machine" && !core.ValidID(x[0]) { // the form of version 1 had names in its list
			id, err := s.machineNamed(r.Context(), r, x[0])
			if err != nil {
				continue // the form asks for the machine
			}
			x = []string{id}
		}
		v.Set("on", kind+x[0])
	}
	if q.Get("when") == "plan" {
		return address("/reports/plans/new", v), nil
	}
	return address("/reports", v), nil
}
