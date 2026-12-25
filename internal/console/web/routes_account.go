package web

// accountRoutes are the first start, the login and the user's own account.
// Services: Setup, Auth.
func (s *Server) accountRoutes() []Route {
	return []Route{
		{Method: get, Pattern: "/setup", Access: SetupOnly, Handler: s.setupPage, Page: "setup"},
		{Method: post, Pattern: "/setup", Access: SetupOnly, Handler: s.setup, Page: "setup", Form: SetupForm{}},

		{Method: get, Pattern: "/login", Access: Public, Handler: s.loginPage, Page: "login"},
		{Method: post, Pattern: "/login", Access: Public, Handler: s.login, Page: "login", Form: LoginForm{}},
		{Method: get, Pattern: "/login/code", Access: CodePending, Handler: s.loginCodePage, Page: "login-code"},
		{Method: post, Pattern: "/login/code", Access: CodePending, Handler: s.loginCode, Page: "login-code", Form: LoginCodeForm{}},
		{Method: post, Pattern: "/logout", Access: AnySession, Handler: s.logout, Form: struct{}{}},

		// The password again, for a fresh proof of identity. The query
		// parameter next says where to go afterwards: see safeNext.
		{Method: get, Pattern: "/reauth", Access: SignedIn, Handler: s.reauthPage, Page: "reauth"},
		{Method: post, Pattern: "/reauth", Access: SignedIn, Handler: s.reauth, Page: "reauth", Form: ReauthForm{}},

		{Method: get, Pattern: "/account", Access: SignedIn, Handler: s.accountPage, Page: "account"},
		{Method: post, Pattern: "/account/password", Access: SignedIn, Handler: s.changePassword, Page: "account", Form: PasswordForm{}},
		{Method: post, Pattern: "/account/sessions/end", Access: SignedIn, Handler: s.endOwnSession, Form: EndSessionForm{}},
		{Method: post, Pattern: "/account/totp", Access: SignedIn, Handler: s.beginCodes, Page: "account-code", Form: struct{}{}},
		{Method: post, Pattern: "/account/totp/confirm", Access: SignedIn, Handler: s.confirmCodes, Page: "account-code", Also: "account-recovery", Form: CodeForm{}},
		{Method: post, Pattern: "/account/totp/disable", Access: SignedIn, Proof: true, Handler: s.disableCodes, Form: struct{}{}},
		{Method: post, Pattern: "/account/totp/recovery-codes", Access: SignedIn, Proof: true, Handler: s.newRecoveryCodes, Page: "account-recovery", Form: struct{}{}},
	}
}
