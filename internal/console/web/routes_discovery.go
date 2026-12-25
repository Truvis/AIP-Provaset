package web

// discoveryRoutes find machines on allowed networks. Service: Discoveries.
func (s *Server) discoveryRoutes() []Route {
	return []Route{
		{Method: get, Pattern: "/discovery", Access: operator, Handler: s.discovery, Page: "discovery"},
		{Method: post, Pattern: "/discovery", Access: operator, Handler: s.startDiscovery, Page: "discovery", Form: DiscoveryForm{}},
		{Method: get, Pattern: "/discovery/{id}", Access: operator, Handler: s.discoveryRun, Page: "discovery-run"},
		{Method: post, Pattern: "/discovery/{id}/cancel", Access: operator, Handler: s.cancelDiscovery, Form: struct{}{}},
		{Method: post, Pattern: "/discovery/{id}/add", Access: operator, Handler: s.addFound, Page: "discovery-run", Form: AddFoundForm{}}, // picked hosts become machines
	}
}
