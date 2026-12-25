package web

// credentialRoutes are the stored SSH keys. Operators see names and
// fingerprints, to pick a key for a machine. Service: Credentials.
func (s *Server) credentialRoutes() []Route {
	return []Route{
		{Method: get, Pattern: "/credentials", Access: operator, Handler: s.credentialsShow},
		{Method: get, Pattern: "/credentials/new", Access: admin, Handler: s.credentialNew},
		{Method: get, Pattern: "/credentials/import", Access: admin, Handler: s.credentialImport},
		{Method: get, Pattern: "/credentials/{id}", Access: operator, Handler: s.credentialShow},
		{Method: post, Pattern: "/credentials/generate", Access: admin, Proof: true, Handler: s.credentialGenerate},
		{Method: post, Pattern: "/credentials/import", Access: admin, Proof: true, Handler: s.credentialImportPost},
		{Method: post, Pattern: "/credentials/{id}/delete", Access: admin, Proof: true, Handler: s.credentialDelete},
	}
}
