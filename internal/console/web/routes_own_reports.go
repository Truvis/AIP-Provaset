package web

// ownReportRoutes are the reports of the organisation itself, beside a flaw, a
// product or a tag. Service: OwnReports.
func (s *Server) ownReportRoutes() []Route {
	return []Route{
		{Method: get, Pattern: "/own-reports", Access: viewer, Handler: s.ownReportList},
		{Method: post, Pattern: "/own-reports", Access: operator, Handler: s.ownReportCreate},
		{Method: get, Pattern: "/own-reports/new", Access: operator, Handler: s.ownReportNew},
		// What the list has below its rows: change one, delete several.
		{Method: post, Pattern: "/own-reports/selection", Access: operator, Handler: s.ownReportSelection},
		{Method: get, Pattern: "/own-reports/import", Access: operator, Handler: s.ownImport},
		{Method: post, Pattern: "/own-reports/import", Access: operator, MaxBody: ImportMaxBody, Handler: s.ownImportPost},
		{Method: get, Pattern: "/own-reports/{id}", Access: operator, Handler: s.ownReportEdit},
		{Method: post, Pattern: "/own-reports/{id}", Access: operator, Handler: s.ownReportChange},
		{Method: post, Pattern: "/own-reports/{id}/delete", Access: operator, Handler: s.ownReportDelete},
	}
}
