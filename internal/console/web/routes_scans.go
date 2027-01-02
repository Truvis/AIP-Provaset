package web

import (
	"net/url"

	"provaset/internal/console/core"
)

// scanRoutes are the area Scans: what runs, what is planned, what is done, the log of
// each machine, and the stop of everything. Services: Scans, Schedules, Logs, and what a scan
// has changed from Vulnerabilities.
func (s *Server) scanRoutes() []Route {
	return []Route{
		{Method: get, Pattern: "/scans", Access: viewer, Handler: s.scanList},
		{Method: get, Pattern: "/scans/new", Access: operator, Handler: s.scanNew},
		{Method: post, Pattern: "/scans", Access: operator, Handler: s.scanCreate}, // now, later or again and again
		{Method: get, Pattern: "/scans/{id}", Access: viewer, Handler: s.scanShow},
		// "/scans/{id}/report" would meet "/scans/plans/{id}" in the router, so the
		// last part is read by the handler.
		{Method: get, Pattern: "/scans/{id}/{what}", Access: operator, Handler: s.scanPart}, // report: it names files and settings, as the commands of a log do
		{Method: post, Pattern: "/scans/{id}/{what}", Access: operator, Handler: s.scanDo},  // stop
		{Method: post, Pattern: "/scans/{id}/machines/{n}/stop", Access: operator, Handler: s.scanStopOne},
		{Method: get, Pattern: logPattern, Access: viewer, Handler: s.logShow},
		{Method: get, Pattern: bundlePattern, Access: operator, Handler: s.supportShow},
		{Method: get, Pattern: "/scans/plans/{id}", Access: operator, Handler: s.scanPlanShow},
		{Method: post, Pattern: "/scans/plans/{id}", Access: operator, Handler: s.scanPlanSave}, // save, pause, go on, delete
		{Method: get, Pattern: "/stop", Access: operator, Urgent: true, Handler: s.stopShow},
		{Method: post, Pattern: "/stop", Access: operator, Urgent: true, Handler: s.stopAll},
		{Method: post, Pattern: "/stop/lift", Access: operator, Handler: s.stopLift},

		// Settings, Logs.
		{Method: get, Pattern: "/settings/logs", Access: viewer, Handler: s.logsShow},
		{Method: get, Pattern: "/settings/logs/export", Access: viewer, Handler: s.logsExport},
		{Method: get, Pattern: "/settings/logs/console", Access: admin, Handler: s.consoleLog},
		{Method: get, Pattern: "/settings/logs/{id}", Access: viewer, Handler: s.logOfRun}, // a search or an update of the content
		{Method: post, Pattern: "/settings/log", Access: admin, Handler: s.logLevelUsual},
	}
}

// scansMoved are the addresses of this area before design A.
func (s *Server) scansMoved() []Moved {
	return []Moved{
		{From: "/scans/export", Access: viewer, Find: s.dataMoved("scans")},
		{From: "/scans/{id}/machines/export", Access: viewer, Find: s.dataMoved("scan")},
		{From: "/scans/{id}/machines/{n}/facts", Access: operator, Find: s.factsMoved},
		{From: "/scans/{id}/machines/{n}/facts/file", Access: admin, Find: s.factsMoved},
		{From: "/scans/plans", Access: operator, To: "/scans?st=plan"},
		{From: "/scans/plans/new", Access: operator, To: "/scans/new?s=rep"},
		{From: "/schedules", Access: operator, To: "/scans?st=plan"},
		{From: "/schedules/new", Access: operator, Find: planNewMoved},
		{From: "/schedules/{id}", Access: operator, To: "/scans/plans/{id}"},
		{From: "/logs", Access: viewer, To: "/settings/logs"},
		{From: "/logs/export", Access: viewer, To: "/settings/logs/export"},
		{From: "/logs/{id}", Access: viewer, To: "/settings/logs/{id}"},
		{From: "/settings/log", Access: admin, To: "/settings/logs/console"},
	}
}

// planNewMoved leads to the form, with the tags that an old link had.
func planNewMoved(r *Request) (string, error) {
	q := url.Values{"s": {"rep"}}
	if tags := r.URL.Query()["tag"]; len(tags) > 0 {
		q["tag"] = tags
	}
	return address("/scans/new", q), nil
}

const (
	logPattern    = "/scans/{id}/machines/{n}/log"
	bundlePattern = "/scans/{id}/machines/{n}/bundle"
)

// logHref is the log of one machine in one scan. n is the place of the machine
// in the scan, from 0, so the log stays when the machine is removed.
func logHref(t core.ScanTarget) string {
	return "/scans/" + t.ScanID + "/machines/" + itoa(t.Position) + "/log"
}
