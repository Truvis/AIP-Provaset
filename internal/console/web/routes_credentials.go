package web

// credentialRoutes are the stored SSH keys. Operators see names and
// fingerprints, to pick a key for a machine. Service: Credentials.
func (s *Server) credentialRoutes() []Route {
	return []Route{
		{Method: get, Pattern: "/credentials", Access: operator, Handler: s.credentials, Page: "credentials"},
		{Method: get, Pattern: "/credentials/new", Access: admin, Proof: true, Handler: s.credentialNew, Page: "credential-new"}, // the proof comes first, so that nobody types a key twice
		{Method: get, Pattern: "/credentials/{id}", Access: operator, Handler: s.credential, Page: "credential"},
		{Method: post, Pattern: "/credentials/generate", Access: admin, Proof: true, Handler: s.generateCredential, Page: "credential-new", Form: CredentialForm{}},
		{Method: post, Pattern: "/credentials/import", Access: admin, Proof: true, Handler: s.importCredential, Page: "credential-new", Form: CredentialForm{}},
		{Method: post, Pattern: "/credentials/{id}/delete", Access: admin, Proof: true, Handler: s.deleteCredential, Page: "credential", Form: struct{}{}},
	}
}
