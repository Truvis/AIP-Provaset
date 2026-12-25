package web

// settingRoutes are the pages below /settings. Services: Users, Tokens,
// Content, Destinations, Audit.
func (s *Server) settingRoutes() []Route {
	return []Route{
		{Method: get, Pattern: "/settings/users", Access: admin},
		{Method: post, Pattern: "/settings/users", Access: admin, Proof: true},
		{Method: get, Pattern: "/settings/users/{id}", Access: admin},
		{Method: post, Pattern: "/settings/users/{id}", Access: admin, Proof: true},
		{Method: post, Pattern: "/settings/users/{id}/reset-password", Access: admin, Proof: true},
		{Method: post, Pattern: "/settings/users/{id}/reset-totp", Access: admin, Proof: true},
		{Method: post, Pattern: "/settings/users/{id}/delete", Access: admin, Proof: true},

		{Method: get, Pattern: "/settings/tokens", Access: admin},
		{Method: post, Pattern: "/settings/tokens", Access: admin, Proof: true},
		// Taking a right away needs no proof: it must be quick.
		{Method: post, Pattern: "/settings/tokens/{id}/revoke", Access: admin},

		{Method: get, Pattern: "/settings/content", Access: viewer},
		{Method: post, Pattern: "/settings/content/pull", Access: operator},

		{Method: get, Pattern: "/settings/notifications", Access: admin},
		{Method: post, Pattern: "/settings/notifications", Access: admin},
		{Method: get, Pattern: "/settings/notifications/{id}", Access: admin},
		{Method: post, Pattern: "/settings/notifications/{id}", Access: admin},
		{Method: post, Pattern: "/settings/notifications/{id}/test", Access: admin},
		{Method: post, Pattern: "/settings/notifications/{id}/delete", Access: admin},

		{Method: get, Pattern: "/settings/audit", Access: admin},
		{Method: get, Pattern: "/settings/audit/export", Access: admin},
	}
}
