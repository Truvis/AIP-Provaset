package web

// ownReportRoutes are the reports of the organisation itself, beside a flaw, a
// product or a tag. Service: OwnReports.
func (s *Server) ownReportRoutes() []Route {
	return []Route{
		{Method: get, Pattern: "/own-reports", Access: viewer, Coming: true},
		{Method: post, Pattern: "/own-reports", Access: operator, Coming: true},
		{Method: get, Pattern: "/own-reports/new", Access: operator, Coming: true},
		{Method: get, Pattern: "/own-reports/import", Access: operator, Coming: true},
		{Method: post, Pattern: "/own-reports/import", Access: operator, MaxBody: ImportMaxBody, Coming: true},
		{Method: post, Pattern: "/own-reports/{id}", Access: operator, Coming: true},
		{Method: post, Pattern: "/own-reports/{id}/delete", Access: operator, Coming: true},
	}
}
