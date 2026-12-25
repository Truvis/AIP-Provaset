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
		{Method: get, Pattern: "/fixes", Access: viewer},
		{Method: get, Pattern: "/fixes/{key}", Access: viewer},

		{Method: get, Pattern: "/findings", Access: viewer},
		{Method: get, Pattern: "/findings/closed", Access: viewer},
		{Method: get, Pattern: "/findings/export", Access: viewer},
		{Method: get, Pattern: "/findings/save-filter", Access: viewer}, // the form for POST /filters
		{Method: post, Pattern: "/findings/selection", Access: operator},
		{Method: post, Pattern: "/findings/change", Access: operator}, // owner, target date, note, ticket link, work state
		{Method: post, Pattern: "/findings/check", Access: operator},  // check again: a scan of their machines
		{Method: get, Pattern: "/findings/{id}", Access: viewer},
		{Method: post, Pattern: "/findings/{id}", Access: operator},
		{Method: post, Pattern: "/findings/{id}/check", Access: operator},

		{Method: get, Pattern: "/exceptions", Access: viewer},
		{Method: post, Pattern: "/exceptions", Access: operator}, // for a finding, a selection, a tag or all machines
		{Method: post, Pattern: "/exceptions/extend", Access: operator},
		{Method: post, Pattern: "/exceptions/revoke", Access: operator},
		{Method: get, Pattern: "/exceptions/{id}", Access: viewer},

		// Every user has filters. Sharing one needs operator, which the service
		// checks.
		{Method: post, Pattern: "/filters", Access: viewer},
		{Method: post, Pattern: "/filters/{id}/delete", Access: viewer},
	}
}
