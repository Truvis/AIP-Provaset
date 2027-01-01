package web

// machineRoutes are the area Machines: the list, one machine with its four tabs,
// adding, changing and removing. Services: Machines, Findings, Scans, HostKeys.
//
// The pages below "old content" still show the old templates in the new frame. A
// form posts to the address that it had: these addresses go together with the
// template that uses them.
func (s *Server) machineRoutes() []Route {
	return []Route{
		// old content
		{Method: get, Pattern: "/machines", Access: viewer, Handler: s.machineList},
		{Method: get, Pattern: "/machines/new", Access: operator, Handler: s.machineNew},
		{Method: post, Pattern: "/machines", Access: operator, Handler: s.machineCreate},
		{Method: get, Pattern: "/machines/import", Access: operator, Handler: s.machineImport},
		{Method: post, Pattern: "/machines/import", Access: operator, MaxBody: ImportMaxBody, Handler: s.machineImportPost},
		{Method: get, Pattern: "/machines/import/template", Access: operator, Handler: s.importTemplate}, // an empty file with the columns
		{Method: post, Pattern: "/machines/selection", Access: operator, Handler: s.machineSelection},    // says what a bulk action will do, changes nothing
		{Method: get, Pattern: "/machines/change", Access: operator, Handler: s.machineSelectAll},        // the same for all that match a filter
		{Method: post, Pattern: "/machines/change", Access: operator, Handler: s.machineChange},
		{Method: get, Pattern: scriptHref, Access: operator, Handler: s.windowsScript}, // sets up a Windows machine
		{Method: get, Pattern: "/machines/{id}", Access: viewer, Handler: s.machineShow},
		{Method: get, Pattern: "/machines/{id}/software", Access: viewer, Handler: s.toMachine}, // the second tab. Until it is built it leads to the first one
		{Method: get, Pattern: "/machines/{id}/services", Access: viewer, Handler: s.toMachine}, // the third one
		{Method: get, Pattern: "/machines/{id}/history", Access: viewer, Handler: s.machineScansShow},
		{Method: get, Pattern: "/machines/{id}/edit", Access: operator, Handler: s.machineEdit},
		{Method: post, Pattern: "/machines/{id}", Access: operator, Handler: s.machineUpdate},
		{Method: post, Pattern: "/machines/{id}/key", Access: operator, Handler: s.machineKey},      // the second step of adding; a new key needs admin and proof
		{Method: get, Pattern: "/machines/{id}/remove", Access: operator, Handler: s.machineRemove}, // the question before the next route
		{Method: post, Pattern: "/machines/{id}/delete", Access: operator, Handler: s.machineDelete},
		{Method: post, Pattern: "/machines/{id}/check", Access: operator, Handler: s.machineCheck},
		{Method: post, Pattern: "/machines/{id}/host-key/fetch", Access: operator, Handler: s.hostKeyFetch},
		{Method: post, Pattern: "/machines/{id}/log-level", Access: operator, Handler: s.logLevelSet},
		{Method: post, Pattern: "/owners", Access: operator, Handler: s.ownerName},
	}
}

// machinesMoved are the addresses of this area before design A.
func (s *Server) machinesMoved() []Moved {
	return []Moved{
		{From: "/machines/export", Access: viewer, Find: s.dataMoved("machines")},
		{From: "/machines/save-filter", Access: viewer, To: "/machines"},
		{From: "/machines/selection", Access: operator, To: "/machines/change"},
		{From: "/machines/{id}/findings", Access: viewer, To: "/machines/{id}"},
		{From: "/machines/{id}/scans", Access: viewer, To: "/machines/{id}/history"},
		{From: "/machines/{id}/activity", Access: viewer, To: "/machines/{id}/history"},
		{From: "/machines/{id}/access", Access: viewer, To: "/settings/logins/refused/{id}"},
		{From: "/machines/{id}/host-key", Access: viewer, To: "/settings/logins/host-keys/{id}"},
		{From: "/machines/{id}/why", Access: viewer, Find: s.whyMoved},
	}
}
