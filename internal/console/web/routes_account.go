package web

// accountRoutes are the first start, the login and the user's own account.
// Services: Setup, Auth.
func (s *Server) accountRoutes() []Route {
	return []Route{
		{Method: get, Pattern: "/setup", Access: SetupOnly},
		{Method: post, Pattern: "/setup", Access: SetupOnly},

		{Method: get, Pattern: "/login", Access: Public},
		{Method: post, Pattern: "/login", Access: Public},
		{Method: get, Pattern: "/login/code", Access: CodePending},
		{Method: post, Pattern: "/login/code", Access: CodePending},
		{Method: post, Pattern: "/logout", Access: AnySession},

		// The password again, for a fresh proof of identity. The query
		// parameter next says where to go afterwards: see safeNext.
		{Method: get, Pattern: "/reauth", Access: SignedIn},
		{Method: post, Pattern: "/reauth", Access: SignedIn},

		{Method: get, Pattern: "/account", Access: SignedIn},
		{Method: post, Pattern: "/account/password", Access: SignedIn},
		{Method: post, Pattern: "/account/sessions/end", Access: SignedIn},
		{Method: post, Pattern: "/account/totp", Access: SignedIn},
		{Method: post, Pattern: "/account/totp/confirm", Access: SignedIn},
		{Method: post, Pattern: "/account/totp/disable", Access: SignedIn, Proof: true},
		{Method: post, Pattern: "/account/totp/recovery-codes", Access: SignedIn, Proof: true},
	}
}
