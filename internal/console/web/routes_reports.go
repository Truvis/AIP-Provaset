package web

// reportRoutes make and hand out reports. Every user may read a finished
// report. Service: Reports.
func (s *Server) reportRoutes() []Route {
	return []Route{
		{Method: get, Pattern: "/reports", Access: viewer},
		{Method: get, Pattern: "/reports/new", Access: operator},
		{Method: post, Pattern: "/reports", Access: operator},
		{Method: get, Pattern: "/reports/{id}", Access: viewer},
		{Method: get, Pattern: "/reports/{id}/file", Access: viewer},
		{Method: post, Pattern: "/reports/{id}/delete", Access: operator},

		// Saved definitions, with or without a schedule.
		{Method: get, Pattern: "/report-plans/{id}", Access: operator},
		{Method: post, Pattern: "/report-plans", Access: operator},
		{Method: post, Pattern: "/report-plans/{id}", Access: operator},
		{Method: post, Pattern: "/report-plans/{id}/run", Access: operator},
		{Method: post, Pattern: "/report-plans/{id}/delete", Access: operator},
	}
}
