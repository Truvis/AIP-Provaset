package web

import "provaset/internal/console/core"

// logPageRoutes are the pages about what a scan did on a machine, and why a
// machine does not have a flaw. The services and the API of the logs are the
// work of another branch, so the pages say Coming: tabs and links that lead here
// appear by themselves on the day on which a page has its handler.
func (s *Server) logPageRoutes() []Route {
	return []Route{
		{Method: get, Pattern: "/logs", Access: viewer, Coming: true}, // ?group=kind, detection, cause or machine
		{Method: get, Pattern: logPattern, Access: viewer, Coming: true},
		{Method: get, Pattern: bundlePattern, Access: operator, Coming: true},
		{Method: get, Pattern: whyPattern, Access: viewer, Coming: true}, // ?cve=CVE-2024-6387
	}
}

const (
	logPattern    = "/scans/{id}/machines/{n}/log"
	bundlePattern = "/scans/{id}/machines/{n}/bundle"
	whyPattern    = "/machines/{id}/why"
)

// logHref is the log of one machine in one scan. n is the place of the machine
// in the scan, from 0, so the log stays when the machine is removed.
func logHref(t core.ScanTarget) string {
	return "/scans/" + t.ScanID + "/machines/" + itoa(t.Position) + "/log"
}
