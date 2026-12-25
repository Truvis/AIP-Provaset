package web

// machineRoutes are the inventory and the steps of "Add a machine". Services:
// Machines, HostKeys, Credentials.
func (s *Server) machineRoutes() []Route {
	return []Route{
		{Method: get, Pattern: "/machines", Access: viewer},
		{Method: get, Pattern: "/machines/new", Access: operator},
		{Method: post, Pattern: "/machines", Access: operator},
		{Method: get, Pattern: "/machines/import", Access: operator},
		{Method: post, Pattern: "/machines/import", Access: operator, MaxBody: ImportMaxBody},
		{Method: get, Pattern: "/machines/{id}", Access: viewer},
		{Method: get, Pattern: "/machines/{id}/edit", Access: operator},
		{Method: post, Pattern: "/machines/{id}", Access: operator},
		{Method: post, Pattern: "/machines/{id}/delete", Access: operator},
		{Method: post, Pattern: "/machines/{id}/check", Access: operator},

		// Host keys. Approving a first key and approving a changed one are
		// two routes, because they need different roles.
		{Method: get, Pattern: "/host-keys", Access: viewer},
		{Method: post, Pattern: "/host-keys/approve", Access: operator}, // several first keys at once
		{Method: post, Pattern: "/machines/{id}/host-key/fetch", Access: operator},
		{Method: post, Pattern: "/host-keys/{id}/approve", Access: operator},
		{Method: post, Pattern: "/host-keys/{id}/approve-changed", Access: admin, Proof: true},
		{Method: post, Pattern: "/host-keys/{id}/reject", Access: operator},
	}
}
