package web

// accountRoutes are the first start, the login and the user's own account.
// Services: Setup, Auth.
func (s *Server) accountRoutes() []Route {
	return []Route{
		{Method: get, Pattern: "/setup", Access: SetupOnly, Handler: s.setupPage},
		{Method: post, Pattern: "/setup", Access: SetupOnly, Handler: s.setupAdmin},

		{Method: get, Pattern: "/login", Access: Public, Handler: s.loginPage},
		{Method: post, Pattern: "/login", Access: Public, Handler: s.login},
		{Method: get, Pattern: "/login/code", Access: CodePending, Handler: s.loginCodePage},
		{Method: post, Pattern: "/login/code", Access: CodePending, Handler: s.loginCode},
		{Method: post, Pattern: "/logout", Access: AnySession, Handler: s.logout},

		// The password again, for a fresh proof of identity. The query
		// parameter next says where to go afterwards: see safeNext.
		{Method: get, Pattern: "/reauth", Access: SignedIn, Handler: s.reauthPage},
		{Method: post, Pattern: "/reauth", Access: SignedIn, Handler: s.reauth},

		{Method: get, Pattern: "/account", Access: SignedIn, Handler: s.accountPage},
		{Method: get, Pattern: "/account/password", Access: SignedIn, Handler: s.passwordShow},
		{Method: post, Pattern: "/account/password", Access: SignedIn, Handler: s.accountPassword},
		{Method: post, Pattern: "/account/sessions/end", Access: SignedIn, Handler: s.accountSessionsEnd},
		{Method: get, Pattern: "/account/totp", Access: SignedIn, Handler: s.totpPage},
		{Method: post, Pattern: "/account/totp", Access: SignedIn, Handler: s.totpBegin},
		{Method: post, Pattern: "/account/totp/confirm", Access: SignedIn, Handler: s.totpConfirm},
		{Method: post, Pattern: "/account/totp/disable", Access: SignedIn, Proof: true, Handler: s.totpDisable},
		{Method: post, Pattern: "/account/totp/recovery-codes", Access: SignedIn, Proof: true, Handler: s.recoveryCodesNew},
		// The codes that the page before has shown, as a text file.
		{Method: post, Pattern: "/account/totp/codes-file", Access: SignedIn, Handler: s.recoveryCodesFile},
	}
}
