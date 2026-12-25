package web

// LogoMaxBody is the limit for the form of a brand: a logo of 1 MiB and the
// lines of text.
const LogoMaxBody = 1<<20 + 64<<10

// reportRoutes make and hand out reports. Every user may read a finished
// report. Service: Reports. What an admin decides about reports is on
// /settings/reports.
func (s *Server) reportRoutes() []Route {
	return []Route{
		{Method: get, Pattern: "/reports", Access: viewer},
		{Method: get, Pattern: "/reports/new", Access: operator},
		{Method: post, Pattern: "/reports", Access: operator},
		{Method: get, Pattern: "/reports/{id}", Access: viewer},
		{Method: get, Pattern: "/reports/{id}/files/{format}", Access: viewer},
		{Method: post, Pattern: "/reports/{id}/keep", Access: operator},
		{Method: post, Pattern: "/reports/{id}/delete", Access: operator},

		// Saved definitions.
		{Method: get, Pattern: "/report-templates", Access: operator},
		{Method: post, Pattern: "/report-templates", Access: operator},
		{Method: get, Pattern: "/report-templates/{id}", Access: operator},
		{Method: post, Pattern: "/report-templates/{id}", Access: operator},
		{Method: post, Pattern: "/report-templates/{id}/delete", Access: operator},

		// How a report looks.
		{Method: get, Pattern: "/report-brands", Access: operator},
		{Method: post, Pattern: "/report-brands", Access: operator, MaxBody: LogoMaxBody},
		{Method: get, Pattern: "/report-brands/{id}", Access: operator},
		{Method: get, Pattern: "/report-brands/{id}/logo", Access: operator},
		{Method: post, Pattern: "/report-brands/{id}", Access: operator, MaxBody: LogoMaxBody},
		{Method: post, Pattern: "/report-brands/{id}/delete", Access: operator},

		// Reports at a time, after a schedule, or by hand from a saved
		// definition.
		{Method: get, Pattern: "/report-plans", Access: operator},
		{Method: post, Pattern: "/report-plans", Access: operator},
		{Method: get, Pattern: "/report-plans/{id}", Access: operator},
		{Method: post, Pattern: "/report-plans/{id}", Access: operator},
		{Method: post, Pattern: "/report-plans/{id}/run", Access: operator},
		{Method: post, Pattern: "/report-plans/{id}/delete", Access: operator},
	}
}
