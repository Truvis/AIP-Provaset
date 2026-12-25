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
		{Method: get, Pattern: "/fixes", Access: viewer, Handler: s.fixes, Page: "fixes"},
		{Method: get, Pattern: "/fixes/{key}", Access: viewer, Handler: s.fix, Page: "fix"},

		{Method: get, Pattern: "/findings", Access: viewer, Handler: s.findings, Page: "findings"},
		{Method: get, Pattern: "/findings/closed", Access: viewer, Handler: s.closed, Page: "closed"},
		{Method: get, Pattern: "/findings/export", Access: viewer, Handler: s.exportFindings},
		{Method: get, Pattern: "/findings/save-filter", Access: viewer, Handler: s.filterPage, Page: "filter-save"}, // the form for POST /filters
		{Method: post, Pattern: "/findings/selection", Access: operator, Handler: s.selectFindings, Page: "findings-confirm", Also: "exception-new", Form: FindingsForm{}},
		{Method: post, Pattern: "/findings/change", Access: operator, Handler: s.changeFindings, Page: "findings-confirm", Form: FindingsForm{}}, // owner, target date, note, ticket link, work state
		{Method: post, Pattern: "/findings/check", Access: operator, Handler: s.checkFindings, Form: FindingsForm{}},                             // check again: a scan of their machines
		{Method: get, Pattern: "/findings/{id}", Access: viewer, Handler: s.finding, Page: "finding"},
		{Method: post, Pattern: "/findings/{id}", Access: operator, Handler: s.changeFinding, Page: "finding", Form: WorkForm{}},
		{Method: post, Pattern: "/findings/{id}/check", Access: operator, Handler: s.checkFinding, Form: struct{}{}},

		{Method: get, Pattern: "/exceptions", Access: viewer, Handler: s.exceptions, Page: "exceptions"},
		{Method: post, Pattern: "/exceptions", Access: operator, Handler: s.createException, Page: "exception-new", Form: ExceptionForm{}}, // for a finding, a selection, a tag or all machines
		{Method: post, Pattern: "/exceptions/extend", Access: operator, Handler: s.extendExceptions, Page: "exception", Form: ExtendForm{}},
		{Method: post, Pattern: "/exceptions/revoke", Access: operator, Handler: s.endExceptions, Form: EndExceptionsForm{}},
		{Method: get, Pattern: "/exceptions/new", Access: operator, Handler: s.exceptionNew, Page: "exception-new"}, // the form for POST /exceptions
		{Method: get, Pattern: "/exceptions/{id}", Access: viewer, Handler: s.exception, Page: "exception"},

		// Every user has filters. Sharing one needs operator, which the service
		// checks.
		{Method: post, Pattern: "/filters", Access: viewer, Handler: s.saveFilter, Page: "filter-save", Form: FilterSaveForm{}},
		{Method: post, Pattern: "/filters/{id}/delete", Access: viewer, Handler: s.deleteFilter, Form: NextForm{}},
	}
}
