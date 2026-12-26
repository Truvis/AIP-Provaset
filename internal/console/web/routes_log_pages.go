package web

import "provaset/internal/console/core"

// logPageRoutes are the pages about what a scan did on a machine, and why a
// machine does not have a flaw. The files that they offer are in routes_logs.go.
func (s *Server) logPageRoutes() []Route {
	return []Route{
		{Method: get, Pattern: "/logs", Access: viewer, Coming: true},      // ?group=kind, detection, cause or machine
		{Method: get, Pattern: "/logs/{id}", Access: viewer, Coming: true}, // a search or an update of the content
		{Method: get, Pattern: logPattern, Access: viewer, Coming: true},
		{Method: get, Pattern: factsPattern, Access: operator, Coming: true},
		{Method: get, Pattern: bundlePattern, Access: operator, Coming: true},
		{Method: get, Pattern: whyPattern, Access: viewer, Coming: true}, // ?cve=CVE-2024-6387
		{Method: post, Pattern: "/machines/{id}/log-level", Access: operator, Coming: true},
	}
}

const (
	logPattern    = "/scans/{id}/machines/{n}/log"
	factsPattern  = "/scans/{id}/machines/{n}/facts"
	bundlePattern = "/scans/{id}/machines/{n}/bundle"
	whyPattern    = "/machines/{id}/why"
)

// logHref is the log of one machine in one scan. n is the place of the machine
// in the scan, from 0, so the log stays when the machine is removed.
func logHref(t core.ScanTarget) string {
	return "/scans/" + t.ScanID + "/machines/" + itoa(t.Position) + "/log"
}
