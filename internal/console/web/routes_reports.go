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
		// Keep or delete, by the field "action". An address below /reports/{id}
		// would be ambiguous with /reports/plans/{id}.
		{Method: post, Pattern: "/reports/{id}", Access: operator},

		// Saved definitions.
		{Method: get, Pattern: "/reports/templates", Access: operator},
		{Method: post, Pattern: "/reports/templates", Access: operator},
		{Method: get, Pattern: "/reports/templates/{id}", Access: operator},
		{Method: post, Pattern: "/reports/templates/{id}", Access: operator},
		{Method: post, Pattern: "/reports/templates/{id}/delete", Access: operator},

		// How a report looks.
		{Method: get, Pattern: "/reports/brands", Access: operator},
		{Method: post, Pattern: "/reports/brands", Access: operator, MaxBody: LogoMaxBody},
		{Method: get, Pattern: "/reports/brands/{id}", Access: operator},
		{Method: get, Pattern: "/reports/brands/logo/{id}", Access: operator},
		{Method: post, Pattern: "/reports/brands/{id}", Access: operator, MaxBody: LogoMaxBody},
		{Method: post, Pattern: "/reports/brands/{id}/delete", Access: operator},

		// Reports at a time, after a schedule, or by hand from a saved
		// definition.
		{Method: get, Pattern: "/reports/plans", Access: operator},
		{Method: post, Pattern: "/reports/plans", Access: operator},
		{Method: get, Pattern: "/reports/plans/{id}", Access: operator},
		{Method: post, Pattern: "/reports/plans/{id}", Access: operator},
		{Method: post, Pattern: "/reports/plans/{id}/run", Access: operator},
		{Method: post, Pattern: "/reports/plans/{id}/delete", Access: operator},
	}
}
