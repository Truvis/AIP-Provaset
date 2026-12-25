package web

// scanRoutes start and show scans. The progress of a running scan comes from
// the live route of the API. Service: Scans.
func (s *Server) scanRoutes() []Route {
	return []Route{
		{Method: get, Pattern: "/scans", Access: viewer, Handler: s.scans, Page: "scans"},
		{Method: post, Pattern: "/scans", Access: operator, Handler: s.startScan, Page: "scan-new", Form: ScanForm{}},
		{Method: get, Pattern: "/scans/new", Access: operator, Handler: s.scanNew, Page: "scan-new"},
		{Method: get, Pattern: "/scans/{id}", Access: viewer, Handler: s.scan, Page: "scan"},
		{Method: get, Pattern: "/scans/{id}/report", Access: viewer, Handler: s.scanReport},
		{Method: post, Pattern: "/scans/{id}/cancel", Access: operator, Handler: s.cancelScan, Form: struct{}{}},
	}
}
