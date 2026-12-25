package web

// settingRoutes are the pages below /settings. Services: Users, Tokens,
// Content, Targets, Reports, Destinations, Audit.
func (s *Server) settingRoutes() []Route {
	return []Route{
		{Method: get, Pattern: "/settings/users", Access: admin, Handler: s.users, Page: "settings-users"},
		{Method: post, Pattern: "/settings/users", Access: admin, Proof: true, Handler: s.createUser, Page: "settings-user-new", Also: "settings-password", Form: UserNewForm{}},
		{Method: get, Pattern: "/settings/users/new", Access: admin, Proof: true, Handler: s.userNew, Page: "settings-user-new"},
		{Method: get, Pattern: "/settings/users/{id}", Access: admin, Handler: s.user, Page: "settings-user"},
		{Method: post, Pattern: "/settings/users/{id}/sessions/end", Access: admin, Handler: s.endUserSessions, Form: EndSessionForm{}}, // quick, so without a proof
		{Method: post, Pattern: "/settings/users/{id}", Access: admin, Proof: true, Handler: s.changeUser, Page: "settings-user", Form: UserForm{}},
		{Method: post, Pattern: "/settings/users/{id}/reset-password", Access: admin, Proof: true, Handler: s.resetPassword, Page: "settings-password", Form: struct{}{}},
		{Method: post, Pattern: "/settings/users/{id}/reset-totp", Access: admin, Proof: true, Handler: s.resetCodes, Form: struct{}{}},
		{Method: post, Pattern: "/settings/users/{id}/delete", Access: admin, Proof: true, Handler: s.deleteOne(s.deleteUser, "/settings/users", "user_deleted"), Form: struct{}{}},

		{Method: get, Pattern: "/settings/tokens", Access: admin, Handler: s.tokens, Page: "settings-tokens"},
		{Method: post, Pattern: "/settings/tokens", Access: admin, Proof: true, Handler: s.createToken, Page: "settings-tokens", Also: "settings-token", Form: TokenForm{}},
		// Taking a right away needs no proof: it must be quick.
		{Method: post, Pattern: "/settings/tokens/{id}/revoke", Access: admin, Handler: s.deleteOne(s.revokeToken, "/settings/tokens", "token_revoked"), Form: struct{}{}},

		{Method: get, Pattern: "/settings/content", Access: viewer, Handler: s.content, Page: "settings-content"},
		{Method: post, Pattern: "/settings/content/pull", Access: operator, Handler: s.pullContent, Page: "settings-content", Form: struct{}{}},

		// Target dates. Everybody sees the rule next to each date and can read
		// the policy through the API.
		{Method: get, Pattern: "/settings/due-dates", Access: admin, Handler: s.dueDates, Page: "settings-due-dates"},
		{Method: post, Pattern: "/settings/due-dates", Access: admin, Handler: s.setDueDates, Page: "settings-due-dates", Form: DueDatesForm{}},

		// The mail domains that can get a report as an attachment.
		{Method: get, Pattern: "/settings/reports", Access: admin, Handler: s.reportSettings, Page: "settings-reports"},
		{Method: post, Pattern: "/settings/reports", Access: admin, Handler: s.saveReportSettings, Page: "settings-reports", Form: ReportSettingsForm{}},

		{Method: get, Pattern: "/settings/notifications", Access: admin, Handler: s.notifications, Page: "settings-notifications"},
		{Method: post, Pattern: "/settings/notifications", Access: admin, Handler: s.saveDestination, Page: "settings-destination", Form: DestinationForm{}},
		{Method: get, Pattern: "/settings/notifications/new", Access: admin, Handler: s.destinationNew, Page: "settings-destination"},
		{Method: post, Pattern: "/settings/notifications/deliveries/{id}/resend", Access: admin, Handler: s.resendDelivery, Form: struct{}{}},
		{Method: get, Pattern: "/settings/notifications/{id}", Access: admin, Handler: s.destination, Page: "settings-destination"},
		{Method: post, Pattern: "/settings/notifications/{id}", Access: admin, Handler: s.saveDestination, Page: "settings-destination", Form: DestinationForm{}},
		{Method: post, Pattern: "/settings/notifications/{id}/test", Access: admin, Handler: s.testDestination, Page: "settings-destination", Form: struct{}{}},
		{Method: post, Pattern: "/settings/notifications/{id}/delete", Access: admin, Handler: s.deleteOne(s.deleteDestination, "/settings/notifications", "destination_deleted"), Form: struct{}{}},

		{Method: get, Pattern: "/settings/audit", Access: admin, Handler: s.audit, Page: "settings-audit"},
		{Method: get, Pattern: "/settings/audit/export", Access: admin, Handler: s.exportAudit},
	}
}
