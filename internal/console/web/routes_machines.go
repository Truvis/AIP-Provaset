package web

// machineRoutes are the inventory, the steps of "Add a machine" and the page
// about machines that cannot be read. Services: Machines, HostKeys,
// Credentials.
func (s *Server) machineRoutes() []Route {
	return []Route{
		{Method: get, Pattern: "/machines", Access: viewer},
		{Method: get, Pattern: "/machines/new", Access: operator},
		{Method: post, Pattern: "/machines", Access: operator},
		{Method: get, Pattern: "/machines/import", Access: operator},
		{Method: post, Pattern: "/machines/import", Access: operator, MaxBody: ImportMaxBody},
		{Method: post, Pattern: "/machines/selection", Access: operator}, // says what a bulk action will do, changes nothing
		{Method: post, Pattern: "/machines/change", Access: operator},
		{Method: get, Pattern: "/machines/{id}", Access: viewer},
		// The parts of a machine. Each has its own address, and /edit are the
		// settings.
		{Method: get, Pattern: "/machines/{id}/access", Access: viewer},
		{Method: get, Pattern: "/machines/{id}/scans", Access: viewer},
		{Method: get, Pattern: "/machines/{id}/host-key", Access: viewer}, // a key that waits or has changed
		{Method: get, Pattern: "/machines/{id}/edit", Access: operator},
		{Method: post, Pattern: "/machines/{id}", Access: operator},
		{Method: post, Pattern: "/machines/{id}/delete", Access: operator},
		{Method: post, Pattern: "/machines/{id}/check", Access: operator},

		{Method: get, Pattern: "/access", Access: viewer},
		{Method: post, Pattern: "/access/check", Access: operator}, // repeats the access check of many machines
		{Method: post, Pattern: "/access/acknowledge", Access: operator},

		// Host keys. Approving a first key and approving a changed one are
		// two routes, because they need different roles.
		{Method: get, Pattern: "/host-keys", Access: viewer},
		{Method: post, Pattern: "/host-keys/approve", Access: operator}, // several first keys at once
		// A pasted fingerprint or list is compared with one key, or with all
		// that wait.
		{Method: post, Pattern: "/host-keys/compare", Access: operator},
		{Method: post, Pattern: "/host-keys/{id}/compare", Access: operator},
		{Method: post, Pattern: "/machines/{id}/host-key/fetch", Access: operator},
		{Method: post, Pattern: "/host-keys/{id}/approve", Access: operator},
		{Method: post, Pattern: "/host-keys/{id}/approve-changed", Access: admin, Proof: true},
		{Method: post, Pattern: "/host-keys/{id}/reject", Access: operator},
	}
}
