package web

// findingRoutes are the fixes, the findings, the exceptions and the saved
// filters. Services: Findings, Exceptions, SavedFilters.
//
// A bulk action is a form of the list. "Select all N that match the filter"
// and every action on more than a handful of rows goes to /findings/selection
// first: a page that says how many findings it touches and what will happen.
// It is a POST because the ids do not fit into an address, and it changes
// nothing.
func (s *Server) findingRoutes() []Route {
	return []Route{
		{Method: get, Pattern: "/fixes", Access: viewer, Handler: s.fixList},
		{Method: get, Pattern: "/fixes/export", Access: viewer, Handler: s.fixExport},
		{Method: get, Pattern: "/fixes/save-filter", Access: viewer, Handler: s.filterNew},
		{Method: get, Pattern: "/fixes/{key}", Access: viewer, Handler: s.fixShow},
		{Method: get, Pattern: "/fixes/{key}/export", Access: viewer, Handler: s.fixMachineExport}, // the machines that need it

		{Method: get, Pattern: "/findings", Access: viewer, Handler: s.findingList},
		{Method: get, Pattern: "/findings/closed", Access: viewer, Handler: s.closedList},
		{Method: get, Pattern: "/findings/export", Access: viewer, Handler: s.findingExport},
		{Method: get, Pattern: "/findings/save-filter", Access: viewer, Handler: s.filterNew}, // the form for POST /filters
		// The page about everything that matches a filter. It has an address,
		// because a link leads to it.
		{Method: get, Pattern: "/findings/selection", Access: operator, Handler: s.findingSelectAll},
		{Method: post, Pattern: "/findings/selection", Access: operator, Handler: s.findingSelection},
		{Method: post, Pattern: "/findings/change", Access: operator, Handler: s.findingsChange}, // owner, target date, note, ticket link, work state
		{Method: post, Pattern: "/findings/check", Access: operator, Handler: s.findingsCheck},   // check again: a scan of their machines
		{Method: get, Pattern: "/findings/{id}", Access: viewer, Handler: s.findingShow},
		{Method: get, Pattern: "/findings/{id}/evidence", Access: viewer, Handler: s.findingEvidence},
		{Method: post, Pattern: "/findings/{id}", Access: operator, Handler: s.findingChange},
		{Method: post, Pattern: "/findings/{id}/check", Access: operator, Handler: s.findingCheck},

		// One flaw on all machines. /cve?q= is the box "Are we affected by it?".
		{Method: get, Pattern: "/cve", Access: viewer, Handler: s.cveAsk},
		{Method: get, Pattern: "/cve/{id}", Access: viewer, Handler: s.cveShow},

		{Method: get, Pattern: "/exceptions", Access: viewer, Handler: s.exceptionList},
		{Method: get, Pattern: "/exceptions/export", Access: viewer, Handler: s.exceptionExport},
		{Method: get, Pattern: "/exceptions/new", Access: operator, Handler: s.exceptionNew},
		{Method: post, Pattern: "/exceptions", Access: operator, Handler: s.exceptionCreate}, // for a finding, a selection, a tag or all machines
		{Method: post, Pattern: "/exceptions/extend", Access: operator, Handler: s.exceptionExtend},
		{Method: post, Pattern: "/exceptions/revoke", Access: operator, Handler: s.exceptionRevoke},
		{Method: get, Pattern: "/exceptions/{id}", Access: viewer, Handler: s.exceptionShow},

		// Every user has filters. Sharing one needs operator, which the service
		// checks.
		{Method: post, Pattern: "/filters", Access: viewer, Handler: s.filterSave},
		{Method: post, Pattern: "/filters/{id}/delete", Access: viewer, Handler: s.filterDelete},
		{Method: post, Pattern: "/filters/pins", Access: viewer, Handler: s.filterPins},
	}
}
