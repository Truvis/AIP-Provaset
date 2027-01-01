package web

// LogoMaxBody is the limit for the form of a brand: a logo of 1 MiB and the
// lines of text.
const LogoMaxBody = 1<<20 + 64<<10

// BuilderMaxBody is the limit for the form of a custom report: forty texts and
// a logo of 1 MiB.
const BuilderMaxBody = 3 << 20

// reportRoutes make and hand out reports. Every user may read a finished
// report. Service: Reports. What an admin decides about reports is on
// /settings/reports.
func (s *Server) reportRoutes() []Route {
	return []Route{
		{Method: get, Pattern: "/reports", Access: viewer, Handler: s.reportList},
		{Method: get, Pattern: "/reports/data/{what}", Access: viewer, Handler: s.dataFile}, // each list as a file, ?format=csv
		{Method: get, Pattern: "/reports/new", Access: operator, Handler: s.reportNew},
		{Method: post, Pattern: "/reports", Access: operator, Handler: s.reportCreate},
		// The report as it would look now. The definition is in the query, and
		// nothing is stored.
		{Method: get, Pattern: "/reports/draft", Access: operator, Handler: s.reportDraft},
		// Several reports at once: one archive, keep, delete.
		{Method: post, Pattern: "/reports/selection", Access: operator, Handler: s.reportSelection},
		{Method: get, Pattern: "/reports/{id}", Access: viewer, Handler: s.reportView},
		{Method: get, Pattern: "/reports/{id}/files/{format}", Access: viewer, Handler: s.reportFile},
		// Keep or delete, by the field "action". An address below /reports/{id}
		// would be ambiguous with /reports/plans/{id}.
		{Method: post, Pattern: "/reports/{id}", Access: operator, Handler: s.reportChange},

		// Saved definitions.
		{Method: get, Pattern: "/reports/templates", Access: operator, Handler: s.reportLibrary},
		{Method: post, Pattern: "/reports/templates", Access: operator, Handler: s.templateCreate},
		{Method: get, Pattern: "/reports/templates/new", Access: operator, Handler: s.templateNew},
		{Method: get, Pattern: "/reports/templates/{id}", Access: operator, Handler: s.templateView},
		{Method: post, Pattern: "/reports/templates/{id}", Access: operator, Handler: s.templateChange},
		{Method: post, Pattern: "/reports/templates/{id}/delete", Access: operator, Handler: s.templateDelete},

		// How a report looks: Settings, Report brands. The old forms post to the old
		// addresses.
		{Method: get, Pattern: "/settings/reports/brands", Access: operator, Handler: s.reportLibrary},
		{Method: get, Pattern: "/settings/reports/brands/new", Access: operator, Handler: s.brandNew},
		{Method: get, Pattern: "/settings/reports/brands/{id}", Access: operator, Handler: s.brandView},
		{Method: get, Pattern: "/settings/reports/brands/logo/{id}", Access: operator, Handler: s.brandLogo},
		{Method: post, Pattern: "/reports/brands", Access: operator, MaxBody: LogoMaxBody, Handler: s.brandCreate},
		{Method: post, Pattern: "/reports/brands/{id}", Access: operator, MaxBody: LogoMaxBody, Handler: s.brandChange},
		{Method: post, Pattern: "/reports/brands/{id}/delete", Access: operator, Handler: s.brandDelete},

		// Reports at a time, after a schedule, or by hand from a saved
		// definition.
		{Method: get, Pattern: "/reports/plans", Access: operator, Handler: s.planList},
		{Method: post, Pattern: "/reports/plans", Access: operator, Handler: s.planCreate},
		{Method: get, Pattern: "/reports/plans/{id}", Access: operator, Handler: s.planView},
		{Method: post, Pattern: "/reports/plans/{id}", Access: operator, Handler: s.planChange},
		{Method: post, Pattern: "/reports/plans/{id}/run", Access: operator, Handler: s.planRun},
		{Method: post, Pattern: "/reports/plans/{id}/delete", Access: operator, Handler: s.planDelete},

		// The builder and what is picked for it. The rest of a custom report stands
		// in customReportRoutes.
		{Method: get, Pattern: "/reports/builder", Access: operator, Handler: s.builderNew},
		{Method: post, Pattern: "/reports/builder", Access: operator, MaxBody: BuilderMaxBody, Handler: s.builderSend},
		{Method: get, Pattern: "/reports/basket", Access: operator, Handler: s.basketShow},
	}
}

// reportsMoved are the addresses of this area before design A.
func (s *Server) reportsMoved() []Moved {
	return []Moved{
		{From: "/reports/brands", Access: operator, To: "/settings/reports/brands"},
		{From: "/reports/brands/new", Access: operator, To: "/settings/reports/brands/new"},
		{From: "/reports/brands/{id}", Access: operator, To: "/settings/reports/brands/{id}"},
		{From: "/reports/brands/logo/{id}", Access: operator, To: "/settings/reports/brands/logo/{id}"},
	}
}
