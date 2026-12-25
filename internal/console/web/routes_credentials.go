package web

// credentialRoutes are the stored SSH keys. Operators see names and
// fingerprints, to pick a key for a machine. Service: Credentials.
func (s *Server) credentialRoutes() []Route {
	return []Route{
		{Method: get, Pattern: "/credentials", Access: operator},
		{Method: get, Pattern: "/credentials/{id}", Access: operator},
		{Method: post, Pattern: "/credentials/generate", Access: admin, Proof: true},
		{Method: post, Pattern: "/credentials/import", Access: admin, Proof: true},
		{Method: post, Pattern: "/credentials/{id}/delete", Access: admin, Proof: true},
	}
}
