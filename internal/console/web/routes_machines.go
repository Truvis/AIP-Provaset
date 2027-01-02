package web

// machineRoutes are the area Machines: the list, one machine with its four tabs,
// adding, changing and removing. Services: Machines, Vulnerabilities, InUse, Scans,
// HostKeys, Credentials, Activity.
func (s *Server) machineRoutes() []Route {
	return []Route{
		{Method: get, Pattern: "/machines", Access: viewer, Handler: s.machineList},
		{Method: get, Pattern: "/machines/new", Access: operator, Handler: s.machineNew}, // ?machine= goes on at the step that is next
		{Method: post, Pattern: "/machines", Access: operator, Handler: s.machineCreate},
		{Method: get, Pattern: "/machines/import", Access: operator, Handler: s.machineImport},
		{Method: post, Pattern: "/machines/import", Access: operator, MaxBody: ImportMaxBody, Handler: s.machineImportPost},
		{Method: get, Pattern: "/machines/import/template", Access: operator, Handler: s.importTemplate}, // an empty file with the columns
		{Method: get, Pattern: "/machines/import/login", Access: operator, Handler: s.importLogin},       // the commands for all that nobody has let in
		{Method: get, Pattern: "/machines/import/login/file", Access: operator, Handler: s.importLoginFile},
		{Method: get, Pattern: "/machines/change", Access: operator, Handler: s.machineMany}, // ?machine= for each one
		{Method: post, Pattern: "/machines/change", Access: operator, Handler: s.machineChange},
		{Method: get, Pattern: scriptHref, Access: operator, Handler: s.windowsScript}, // sets up a Windows machine
		{Method: get, Pattern: "/machines/{id}", Access: viewer, Handler: s.machineShow},
		{Method: get, Pattern: "/machines/{id}/software", Access: viewer, Handler: s.machineSoftware},
		{Method: get, Pattern: "/machines/{id}/services", Access: viewer, Handler: s.machineServices},
		{Method: get, Pattern: "/machines/{id}/history", Access: viewer, Handler: s.machineHistory},
		{Method: get, Pattern: "/machines/{id}/edit", Access: operator, Handler: s.machineEdit},
		{Method: post, Pattern: "/machines/{id}", Access: operator, Handler: s.machineUpdate},
		{Method: get, Pattern: "/machines/{id}/remove", Access: operator, Handler: s.machineRemove}, // the question before the next route
		{Method: post, Pattern: "/machines/{id}/delete", Access: operator, Handler: s.machineDelete},
		{Method: post, Pattern: "/machines/{id}/check", Access: operator, Handler: s.machineCheck}, // "Scan now", and the check of the login
		// The steps of adding. A new login needs admin and a fresh proof of who it is.
		{Method: post, Pattern: "/machines/{id}/key", Access: operator, Handler: s.machineKey},
		{Method: post, Pattern: "/machines/{id}/host-key/fetch", Access: operator, Handler: s.hostKeyFetch},
		{Method: post, Pattern: "/machines/{id}/host-key", Access: operator, Handler: s.machineHostKey},

		// For old pages of other areas: the boxes of a list of machines in Settings, and how much
		// the next scans write down in Logs. They go together with these pages.
		{Method: post, Pattern: "/machines/selection", Access: operator, Handler: s.machineSelection},
		{Method: post, Pattern: "/machines/{id}/log-level", Access: operator, Handler: s.logLevelSet},
		{Method: post, Pattern: "/owners", Access: operator, Handler: s.ownerName},
	}
}

// machinesMoved are the addresses of this area before design A.
func (s *Server) machinesMoved() []Moved {
	return []Moved{
		{From: "/machines/export", Access: viewer, Find: s.dataMoved("machines")},
		{From: "/machines/save-filter", Access: viewer, To: "/machines"},
		{From: "/machines/selection", Access: operator, Find: s.selectionMoved},
		{From: "/machines/{id}/findings", Access: viewer, To: "/machines/{id}"},
		{From: "/machines/{id}/scans", Access: viewer, To: "/machines/{id}/history"},
		{From: "/machines/{id}/activity", Access: viewer, To: "/machines/{id}/history"},
		{From: "/machines/{id}/access", Access: viewer, To: "/settings/logins/refused/{id}"},
		{From: "/machines/{id}/host-key", Access: viewer, To: "/settings/logins/host-keys/{id}"},
		{From: "/machines/{id}/why", Access: viewer, Find: s.whyMoved},
	}
}
