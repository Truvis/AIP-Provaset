package web

import "provaset/internal/console/core"

// logPageRoutes are the pages about what a scan did on a machine, and why a
// machine does not have a flaw. The files that they offer are in routes_logs.go.
func (s *Server) logPageRoutes() []Route {
	return []Route{
		{Method: get, Pattern: "/logs", Access: viewer, Handler: s.logsShow}, // ?group=kind, scan, detection, cause or machine
		{Method: get, Pattern: "/logs/export", Access: viewer, Handler: s.logsExport},
		{Method: get, Pattern: "/logs/{id}", Access: viewer, Handler: s.logOfRun}, // a search or an update of the content
		{Method: get, Pattern: logPattern, Access: viewer, Handler: s.logShow},
		{Method: get, Pattern: factsPattern, Access: operator, Handler: s.factsShow},
		{Method: get, Pattern: bundlePattern, Access: operator, Handler: s.bundleShow},
		{Method: get, Pattern: whyPattern, Access: viewer, Handler: s.whyShow}, // ?cve=CVE-2024-6387
		{Method: post, Pattern: "/machines/{id}/log-level", Access: operator, Handler: s.logLevelSet},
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
