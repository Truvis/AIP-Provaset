package web

// vulnerabilityRoutes are the area Vulnerabilities: the list with one row for each
// thing to fix, the page of one, and the page of a CVE. Service: Vulnerabilities, and
// Attacks for the day on which a CVE was first used.
func (s *Server) vulnerabilityRoutes() []Route {
	return []Route{
		{Method: get, Pattern: "/vulnerabilities", Access: viewer, Handler: s.vulnList},
		{Method: get, Pattern: "/vulnerabilities/{key}", Access: viewer, Handler: s.vulnShow}, // ?scan= follows a scan, ?ask= opens a form
		// Status, person and date. The service checks who may change what.
		{Method: post, Pattern: "/vulnerabilities/{key}", Access: contributor, Handler: s.vulnSave},
		{Method: post, Pattern: "/vulnerabilities/{key}/ask", Access: viewer, Handler: s.vulnAsk},          // whether the risk can be accepted
		{Method: post, Pattern: "/vulnerabilities/{key}/check", Access: contributor, Handler: s.vulnCheck}, // a scan of its machines
		{Method: post, Pattern: "/vulnerabilities/{key}/comments", Access: contributor, Handler: s.vulnComment},
		{Method: post, Pattern: "/vulnerabilities/{key}/comments/{id}/remove", Access: contributor, Handler: s.vulnCommentRemove},
		{Method: post, Pattern: "/vulnerabilities/{key}/requests/{id}", Access: operator, Handler: s.vulnAnswer}, // accept, or refuse
		{Method: get, Pattern: "/cve/{id}", Access: viewer, Handler: s.cvePage},
		{Method: post, Pattern: "/cve/{id}/watch", Access: viewer, Handler: s.cveWatch}, // "Tell me when there is"
		// A file with everything that was read for one CVE on one machine, for an auditor.
		{Method: get, Pattern: "/findings/{id}/evidence", Access: viewer, Handler: s.findingEvidence},
	}
}

// vulnerabilitiesMoved are the addresses of this area before design A: findings, fixes,
// exceptions, tasks and what belonged to them. One thing to fix is one page now.
func (s *Server) vulnerabilitiesMoved() []Moved {
	return []Moved{
		{From: "/findings", Access: viewer, Find: s.findingsMoved},
		{From: "/findings/closed", Access: viewer, To: "/vulnerabilities?st=fixed"},
		{From: "/findings/export", Access: viewer, Find: s.dataMoved("findings")},
		{From: "/findings/save-filter", Access: viewer, Find: s.findingsMoved},
		{From: "/findings/selection", Access: operator, Find: s.findingsMoved},
		{From: "/findings/{id}", Access: viewer, Find: s.ofFinding},
		{From: "/fixes", Access: viewer, Find: s.findingsMoved},
		{From: "/fixes/export", Access: viewer, Find: s.dataMoved("updates")},
		{From: "/fixes/save-filter", Access: viewer, Find: s.findingsMoved},
		{From: "/fixes/{key}", Access: viewer, Find: s.fixMoved},
		{From: "/fixes/{key}/export", Access: viewer, Find: s.dataMoved("update")},
		{From: "/exceptions", Access: viewer, To: "/vulnerabilities?st=accepted"},
		{From: "/exceptions/export", Access: viewer, Find: s.dataMoved("exceptions")},
		{From: "/exceptions/new", Access: operator, To: "/vulnerabilities"},
		{From: "/exceptions/{id}", Access: viewer, Find: s.ofException},
		{From: "/cve", Access: viewer, Find: s.cveMoved},
		{From: "/tasks", Access: viewer, Find: s.tasksMoved},
		{From: "/tasks/new", Access: operator, To: "/vulnerabilities"},
		{From: "/tasks/calendar", Access: viewer, To: "/reports?type=work"},
		{From: "/tasks/{id}", Access: viewer, Find: s.ofTask},
	}
}
