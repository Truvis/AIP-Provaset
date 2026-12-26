package web

// machineRoutes are the inventory, the steps of "Add a machine" and the page
// about machines that cannot be read. Services: Machines, HostKeys,
// Credentials.
func (s *Server) machineRoutes() []Route {
	return []Route{
		{Method: get, Pattern: "/machines", Access: viewer, Handler: s.machineList},
		{Method: get, Pattern: "/machines/export", Access: viewer, Handler: s.machineExport},
		{Method: get, Pattern: "/machines/save-filter", Access: viewer, Handler: s.filterNew},
		{Method: get, Pattern: "/machines/new", Access: operator, Handler: s.machineNew},
		{Method: post, Pattern: "/machines", Access: operator, Handler: s.machineCreate},
		{Method: get, Pattern: "/machines/import", Access: operator, Handler: s.machineImport},
		{Method: post, Pattern: "/machines/import", Access: operator, MaxBody: ImportMaxBody, Handler: s.machineImportPost},
		{Method: get, Pattern: "/machines/import/template", Access: operator, Handler: s.importTemplate}, // an empty file with the columns
		{Method: post, Pattern: "/machines/selection", Access: operator, Handler: s.machineSelection},    // says what a bulk action will do, changes nothing
		{Method: get, Pattern: "/machines/selection", Access: operator, Handler: s.machineSelectAll},     // the same for all that match a filter
		{Method: post, Pattern: "/machines/change", Access: operator, Handler: s.machineChange},
		{Method: get, Pattern: "/machines/{id}", Access: viewer, Handler: s.machineShow},
		// The parts of a machine. Each has its own address, and /edit are the
		// settings.
		{Method: get, Pattern: "/machines/{id}/findings", Access: viewer, Handler: s.machineFindingsShow},
		{Method: get, Pattern: "/machines/{id}/access", Access: viewer, Handler: s.machineAccessShow},
		{Method: get, Pattern: "/machines/{id}/scans", Access: viewer, Handler: s.machineScansShow},
		{Method: get, Pattern: "/machines/{id}/activity", Access: viewer, Handler: s.machineActivityShow},
		{Method: get, Pattern: "/machines/{id}/host-key", Access: viewer, Handler: s.hostKeyShow}, // a key that waits or has changed
		{Method: get, Pattern: "/machines/{id}/edit", Access: operator, Handler: s.machineEdit},
		{Method: post, Pattern: "/machines/{id}", Access: operator, Handler: s.machineUpdate},
		{Method: post, Pattern: "/machines/{id}/key", Access: operator, Handler: s.machineKey},      // the second step of "Add a machine"; a new key needs admin and proof
		{Method: get, Pattern: "/machines/{id}/remove", Access: operator, Handler: s.machineRemove}, // the question before the next route
		{Method: post, Pattern: "/machines/{id}/delete", Access: operator, Handler: s.machineDelete},
		{Method: post, Pattern: "/machines/{id}/check", Access: operator, Handler: s.machineCheck},

		{Method: get, Pattern: "/access", Access: viewer, Handler: s.accessShow},
		{Method: post, Pattern: "/access/check", Access: operator, Handler: s.accessCheck}, // repeats the access check of many machines
		{Method: post, Pattern: "/access/acknowledge", Access: operator, Handler: s.accessAcknowledge},
		{Method: post, Pattern: "/access/ask", Access: operator, Handler: s.accessAsk}, // each owner gets the list of the own machines

		// Host keys. Approving a first key and approving a changed one are
		// two routes, because they need different roles.
		{Method: get, Pattern: "/host-keys", Access: viewer, Handler: s.hostKeyList},
		{Method: post, Pattern: "/host-keys/approve", Access: operator, Handler: s.hostKeysApprove}, // several first keys at once
		// A pasted fingerprint or list is compared with one key, or with all
		// that wait.
		{Method: post, Pattern: "/host-keys/compare", Access: operator, Handler: s.hostKeysCompare},
		{Method: post, Pattern: "/host-keys/{id}/compare", Access: operator, Handler: s.hostKeyCompare},
		{Method: post, Pattern: "/machines/{id}/host-key/fetch", Access: operator, Handler: s.hostKeyFetch},
		{Method: post, Pattern: "/host-keys/{id}/approve", Access: operator, Handler: s.hostKeyApprove},
		{Method: post, Pattern: "/host-keys/{id}/approve-changed", Access: admin, Proof: true, Handler: s.hostKeyApproveChanged},
		{Method: post, Pattern: "/host-keys/{id}/reject", Access: operator, Handler: s.hostKeyReject},
	}
}
