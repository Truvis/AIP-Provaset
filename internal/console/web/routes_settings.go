package web

// settingRoutes are the pages below /settings. Services: Users, Tokens,
// Content, Targets, Reports, Destinations, Audit.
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

		// Target dates. Everybody sees the rule next to each date and can read
		// the policy through the API.
		{Method: get, Pattern: "/settings/due-dates", Access: admin},
		{Method: post, Pattern: "/settings/due-dates", Access: admin},

		// The mail domains that can get a report as an attachment.
		{Method: get, Pattern: "/settings/reports", Access: admin},
		{Method: post, Pattern: "/settings/reports", Access: admin},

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
