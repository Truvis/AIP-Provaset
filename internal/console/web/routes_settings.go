package web

// settingRoutes are the pages below /settings. Services: Users, Tokens,
// Content, Targets, Reports, Destinations, Audit.
func (s *Server) settingRoutes() []Route {
	return []Route{
		// All pages of the settings. Each entry is there for who may open it.
		{Method: get, Pattern: "/settings", Access: viewer, Handler: s.settingsStart},

		{Method: get, Pattern: "/settings/users", Access: admin, Handler: s.userList},
		{Method: post, Pattern: "/settings/users", Access: admin, Proof: true, Handler: s.userCreate},
		{Method: get, Pattern: "/settings/users/new", Access: admin, Handler: s.userNew},
		{Method: get, Pattern: "/settings/users/{id}", Access: admin, Handler: s.userPage},
		{Method: post, Pattern: "/settings/users/{id}", Access: admin, Proof: true, Handler: s.userChange},
		// Ending a session needs no proof: it must be quick.
		{Method: post, Pattern: "/settings/users/{id}/sessions", Access: admin, Handler: s.userEndSessions},
		{Method: post, Pattern: "/settings/users/{id}/reset-password", Access: admin, Proof: true, Handler: s.userResetPassword},
		{Method: post, Pattern: "/settings/users/{id}/reset-totp", Access: admin, Proof: true, Handler: s.userResetCode},
		{Method: post, Pattern: "/settings/users/{id}/delete", Access: admin, Proof: true, Handler: s.userDelete},

		{Method: get, Pattern: "/settings/tokens", Access: admin, Handler: s.tokenList},
		{Method: post, Pattern: "/settings/tokens", Access: admin, Proof: true, Handler: s.tokenCreate},
		// Taking a right away needs no proof: it must be quick.
		{Method: post, Pattern: "/settings/tokens/{id}/revoke", Access: admin, Handler: s.tokenRevoke},

		{Method: get, Pattern: "/settings/content", Access: viewer, Handler: s.contentState},
		{Method: post, Pattern: "/settings/content/pull", Access: operator, Handler: s.contentPull},

		// Target dates. Everybody sees the rule next to each date and can read
		// the policy through the API.
		{Method: get, Pattern: "/settings/due-dates", Access: admin, Handler: s.dueDates},
		{Method: post, Pattern: "/settings/due-dates", Access: admin, Handler: s.dueDatesSet},

		// The mail domains that can get a report as an attachment.
		{Method: get, Pattern: "/settings/reports", Access: admin, Handler: s.reportSettings},
		{Method: post, Pattern: "/settings/reports", Access: admin, Handler: s.reportSettingsSave},

		{Method: get, Pattern: "/settings/notifications", Access: admin, Handler: s.notificationList},
		{Method: post, Pattern: "/settings/notifications", Access: admin, Handler: s.notificationSave},
		{Method: get, Pattern: "/settings/notifications/new", Access: admin, Handler: s.destinationNew},
		{Method: get, Pattern: "/settings/notifications/{id}", Access: admin, Handler: s.destinationPage},
		{Method: post, Pattern: "/settings/notifications/{id}", Access: admin, Handler: s.destinationChange},
		{Method: post, Pattern: "/settings/notifications/{id}/test", Access: admin, Handler: s.destinationTest},
		{Method: post, Pattern: "/settings/notifications/{id}/resend", Access: admin, Handler: s.destinationResend},
		{Method: post, Pattern: "/settings/notifications/{id}/delete", Access: admin, Handler: s.destinationDelete},

		{Method: get, Pattern: "/settings/audit", Access: auditor, Handler: s.auditList},
		{Method: get, Pattern: "/settings/audit/export", Access: auditor, Handler: s.auditExport},

		// The lists about attacks, their age, and the switch for the links to threat
		// reports. What the lists changed here has a page of its own.
		{Method: get, Pattern: "/settings/attacks", Access: viewer, Handler: s.attackData},
		{Method: post, Pattern: "/settings/attacks", Access: admin, Handler: s.attackDataSet},
		{Method: get, Pattern: "/attacks/changes", Access: viewer, Handler: s.attackChanges}, // ?cve=

		{Method: get, Pattern: "/settings/log", Access: admin, Handler: s.consoleLog},
		{Method: post, Pattern: "/settings/log", Access: admin, Handler: s.logLevelUsual},

		{Method: get, Pattern: "/settings/about", Access: admin, Handler: s.about},

		{Method: get, Pattern: "/settings/appearance", Access: admin, Handler: s.organisationLook},
		{Method: post, Pattern: "/settings/appearance", Access: admin, Handler: s.organisationLookSet},
		// The theme of a colour that is not stored yet, for the preview.
		{Method: get, Pattern: "/settings/appearance/colour/{file}", Access: admin, Handler: s.colourStyle},

		{Method: get, Pattern: "/settings/teams", Access: admin, Handler: s.teamList},
		{Method: get, Pattern: "/settings/teams/new", Access: admin, Handler: s.teamNew},
		{Method: post, Pattern: "/settings/teams", Access: admin, Handler: s.teamCreate},
		{Method: get, Pattern: "/settings/teams/{id}", Access: admin, Handler: s.teamPage},
		{Method: post, Pattern: "/settings/teams/{id}", Access: admin, Handler: s.teamChange},
		{Method: post, Pattern: "/settings/teams/{id}/delete", Access: admin, Handler: s.teamDelete},

		{Method: get, Pattern: "/settings/walls", Access: admin, Handler: s.wallList},
		{Method: post, Pattern: "/settings/walls", Access: admin, Proof: true, Handler: s.wallCreate},
		{Method: post, Pattern: "/settings/walls/{id}/revoke", Access: admin, Handler: s.wallRevoke},
	}
}
