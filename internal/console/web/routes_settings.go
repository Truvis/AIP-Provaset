package web

import "slices"

// settingRoutes are the area Settings with its twelve entries. A form posts to the address of
// its own page, so that a page with a mistake can be loaded again. Services: Users, Teams,
// Tokens, Walls, Content, Attacks, Reviews, OwnReports, Targets, Reports, Destinations, Audit,
// Discovery, Credentials, HostKeys, Machines, Logs, Appearances.
func (s *Server) settingRoutes() []Route {
	return slices.Concat(s.settingsOfConsole(), s.settingsOfLogins(), s.settingsOfContent(), s.formsOfNewMachine())
}

func (s *Server) settingsOfConsole() []Route {
	return []Route{
		// The list of all pages. Each entry is there for who may open it.
		{Method: get, Pattern: "/settings", Access: viewer, Handler: s.settingsStart},

		{Method: get, Pattern: "/settings/users", Access: admin, Handler: s.userList},
		{Method: get, Pattern: "/settings/users/new", Access: admin, Handler: s.userNew},
		{Method: post, Pattern: "/settings/users/new", Access: admin, Proof: true, Handler: s.userCreate},
		{Method: get, Pattern: "/settings/users/{id}", Access: admin, Handler: s.userPage},
		{Method: post, Pattern: "/settings/users/{id}", Access: admin, Proof: true, Handler: s.userChange},
		// Ending a session needs no proof: it must be quick.
		{Method: post, Pattern: "/settings/users/{id}/sessions", Access: admin, Handler: s.userEndSessions},
		{Method: post, Pattern: "/settings/users/{id}/reset-password", Access: admin, Proof: true, Handler: s.userResetPassword},
		{Method: post, Pattern: "/settings/users/{id}/reset-totp", Access: admin, Proof: true, Handler: s.userResetCode},
		{Method: post, Pattern: "/settings/users/{id}/delete", Access: admin, Proof: true, Handler: s.userDelete},
		{Method: get, Pattern: "/settings/teams/new", Access: admin, Handler: s.teamNew},
		{Method: post, Pattern: "/settings/teams/new", Access: admin, Handler: s.teamCreate},
		{Method: get, Pattern: "/settings/teams/{id}", Access: admin, Handler: s.teamPage},
		{Method: post, Pattern: "/settings/teams/{id}", Access: admin, Handler: s.teamChange},
		{Method: post, Pattern: "/settings/teams/{id}/delete", Access: admin, Handler: s.teamDelete},

		{Method: get, Pattern: "/settings/api", Access: admin, Handler: s.apiShow},
		{Method: get, Pattern: "/settings/api/tokens/new", Access: admin, Handler: s.tokenNew},
		{Method: post, Pattern: "/settings/api/tokens/new", Access: admin, Proof: true, Handler: s.tokenCreate},
		// Taking a right away needs no proof: it must be quick.
		{Method: post, Pattern: "/settings/api/tokens/{id}/revoke", Access: admin, Handler: s.tokenRevoke},
		{Method: get, Pattern: "/settings/api/screens/new", Access: admin, Handler: s.screenNew},
		{Method: post, Pattern: "/settings/api/screens/new", Access: admin, Proof: true, Handler: s.screenCreate},
		{Method: post, Pattern: "/settings/api/screens/{id}/revoke", Access: admin, Handler: s.screenRevoke},

		// Everybody sees the date of a vulnerability and can read the rules through the API.
		{Method: get, Pattern: "/settings/due-dates", Access: admin, Handler: s.dueDates},
		{Method: post, Pattern: "/settings/due-dates", Access: admin, Handler: s.dueDatesSet},

		// The mail domains that can get a report as an attachment.
		{Method: get, Pattern: "/settings/reports", Access: admin, Handler: s.reportSettings},
		{Method: post, Pattern: "/settings/reports", Access: admin, Handler: s.reportSettingsSave},

		{Method: get, Pattern: "/settings/notifications", Access: admin, Handler: s.notificationList},
		{Method: post, Pattern: "/settings/notifications", Access: admin, Handler: s.notificationSave}, // the time of the daily summary
		{Method: get, Pattern: "/settings/notifications/new", Access: admin, Handler: s.destinationNew},
		{Method: post, Pattern: "/settings/notifications/new", Access: admin, Handler: s.destinationCreate},
		{Method: get, Pattern: "/settings/notifications/{id}", Access: admin, Handler: s.destinationPage},
		{Method: post, Pattern: "/settings/notifications/{id}", Access: admin, Handler: s.destinationChange},
		{Method: post, Pattern: "/settings/notifications/{id}/test", Access: admin, Handler: s.destinationTest},
		{Method: post, Pattern: "/settings/notifications/{id}/resend", Access: admin, Handler: s.destinationResend},
		{Method: post, Pattern: "/settings/notifications/{id}/delete", Access: admin, Handler: s.destinationDelete},

		{Method: get, Pattern: "/settings/appearance", Access: admin, Handler: s.organisationLook},
		{Method: post, Pattern: "/settings/appearance", Access: admin, Handler: s.organisationLookSet},
		// The theme of a colour that is not stored yet, for the preview.
		{Method: get, Pattern: "/settings/appearance/colour/{file}", Access: admin, Handler: s.colourStyle},

		// The log of one run is a page of the scans: routes_scans.go. What the console itself
		// says is for admins, which the handler asks for.
		{Method: get, Pattern: "/settings/logs", Access: viewer, Handler: s.logsShow},
		{Method: post, Pattern: "/settings/logs", Access: admin, Handler: s.logUsualSet},
		{Method: get, Pattern: "/settings/logs/export", Access: viewer, Handler: s.logsExport},

		{Method: get, Pattern: "/settings/audit", Access: auditor, Handler: s.auditList},
		{Method: get, Pattern: "/settings/audit/export", Access: auditor, Handler: s.auditExport},

		{Method: get, Pattern: "/settings/about", Access: admin, Handler: s.about},
	}
}

// settingsOfLogins are "Discovery" and "Logins and keys".
func (s *Server) settingsOfLogins() []Route {
	return []Route{
		{Method: get, Pattern: "/settings/discovery", Access: operator, Handler: s.discoveryShow},
		{Method: post, Pattern: "/settings/discovery", Access: operator, Handler: s.discoveryStart},
		{Method: post, Pattern: "/settings/discovery/take-back", Access: operator, Handler: s.discoveryTakeBack}, // an address that was left out
		{Method: get, Pattern: "/settings/discovery/{id}", Access: operator, Handler: s.discoveryRun},
		{Method: post, Pattern: "/settings/discovery/{id}/cancel", Access: operator, Handler: s.discoveryCancel},
		{Method: post, Pattern: "/settings/discovery/{id}/leave-out", Access: operator, Handler: s.discoveryLeave},
		{Method: post, Pattern: "/settings/discovery/{id}/add", Access: operator, Handler: s.discoveryAdd}, // picked addresses become machines

		{Method: get, Pattern: "/settings/logins", Access: operator, Handler: s.loginsShow},
		{Method: get, Pattern: "/settings/logins/new", Access: admin, Handler: s.loginNew},
		{Method: post, Pattern: "/settings/logins/new", Access: admin, Proof: true, Handler: s.loginCreate},
		{Method: get, Pattern: "/settings/logins/{id}", Access: operator, Handler: s.loginShow},
		{Method: post, Pattern: "/settings/logins/{id}/delete", Access: admin, Proof: true, Handler: s.loginDelete},

		// Machines that do not let the console in, and one of them with the way to repair it.
		{Method: get, Pattern: "/settings/logins/refused", Access: viewer, Handler: s.refusedShow},
		{Method: get, Pattern: "/settings/logins/refused/{id}", Access: viewer, Handler: s.repairShow},
		{Method: post, Pattern: "/settings/logins/refused/check", Access: operator, Handler: s.refusedCheck}, // tries the login again
		{Method: post, Pattern: "/settings/logins/refused/fine", Access: operator, Handler: s.refusedFine},
		{Method: post, Pattern: "/settings/logins/refused/ask", Access: operator, Handler: s.refusedAsk}, // each owner gets the list of the own machines

		// The id is that of the machine.
		{Method: get, Pattern: "/settings/logins/host-keys", Access: viewer, Handler: s.hostKeyList},
		{Method: post, Pattern: "/settings/logins/host-keys", Access: operator, Handler: s.hostKeysDecide}, // several first keys at once
		{Method: post, Pattern: "/settings/logins/host-keys/compare", Access: operator, Handler: s.hostKeysCompare},
		{Method: get, Pattern: "/settings/logins/host-keys/{id}", Access: viewer, Handler: s.hostKeyShow},
		{Method: post, Pattern: "/settings/logins/host-keys/{id}/decide", Access: operator, Handler: s.hostKeyDecide},
		{Method: post, Pattern: "/settings/logins/host-keys/{id}/change", Access: admin, Proof: true, Handler: s.hostKeyChange}, // a key that is another one than before
	}
}

// formsOfNewMachine are the keys and host keys in the steps of "Add a machine", and what other
// pages of a machine still post here.
func (s *Server) formsOfNewMachine() []Route {
	return []Route{
		{Method: post, Pattern: "/credentials/generate", Access: admin, Proof: true, Handler: s.credentialGenerate},
		{Method: post, Pattern: "/host-keys/{id}/compare", Access: operator, Handler: s.hostKeyCompare},
		{Method: post, Pattern: "/host-keys/{id}/approve", Access: operator, Handler: s.hostKeyApprove},
		{Method: post, Pattern: "/host-keys/{id}/reject", Access: operator, Handler: s.hostKeyReject},
		{Method: post, Pattern: "/access/check", Access: operator, Handler: s.refusedCheck},
		{Method: post, Pattern: "/access/acknowledge", Access: operator, Handler: s.refusedFine},
	}
}

// settingsOfContent are "Detection content": the checks, their review, the packages without
// data, and the links to own reports.
func (s *Server) settingsOfContent() []Route {
	return []Route{
		{Method: get, Pattern: "/settings/content", Access: viewer, Handler: s.contentState},
		{Method: post, Pattern: "/settings/content/pull", Access: operator, Handler: s.contentPull},
		{Method: post, Pattern: "/settings/content/threat-reports", Access: admin, Handler: s.threatReportsSet},
		{Method: get, Pattern: "/settings/content/gaps", Access: viewer, Handler: s.contentGaps},

		{Method: get, Pattern: "/settings/content/checks", Access: viewer, Handler: s.checksShow},
		{Method: get, Pattern: "/settings/content/checks/{id}", Access: viewer, Handler: s.checkShow},

		{Method: get, Pattern: "/settings/content/review/{id}", Access: reviewer, Handler: s.reviewShow},
		{Method: post, Pattern: "/settings/content/review/{id}", Access: reviewer, Handler: s.reviewDecide},            // approve or reject
		{Method: post, Pattern: "/settings/content/review/{id}/evaluate", Access: reviewer, Handler: s.reviewEvaluate}, // reads a machine now, stores nothing

		{Method: get, Pattern: "/settings/content/links", Access: viewer, Handler: s.linkList},
		{Method: get, Pattern: "/settings/content/links/new", Access: operator, Handler: s.linkNew},
		{Method: post, Pattern: "/settings/content/links/new", Access: operator, Handler: s.linkCreate},
		{Method: get, Pattern: "/settings/content/links/import", Access: operator, Handler: s.linkImport},
		{Method: post, Pattern: "/settings/content/links/import", Access: operator, MaxBody: ImportMaxBody, Handler: s.linkImportPost},
		{Method: get, Pattern: "/settings/content/links/{id}", Access: operator, Handler: s.linkEdit},
		{Method: post, Pattern: "/settings/content/links/{id}", Access: operator, Handler: s.linkChange},
		{Method: post, Pattern: "/settings/content/links/{id}/delete", Access: operator, Handler: s.linkDelete},
	}
}

// settingsMoved are the addresses of this area before design A.
func (s *Server) settingsMoved() []Moved {
	return []Moved{
		{From: "/discovery", Access: operator, To: "/settings/discovery"},
		{From: "/discovery/{id}", Access: operator, To: "/settings/discovery/{id}"},
		{From: "/credentials", Access: operator, To: "/settings/logins"},
		{From: "/credentials/new", Access: admin, To: "/settings/logins/new"},
		{From: "/credentials/import", Access: admin, To: "/settings/logins/new?how=own"},
		{From: "/credentials/{id}", Access: operator, To: "/settings/logins/{id}"},
		{From: "/access", Access: viewer, To: "/settings/logins/refused"},
		{From: "/host-keys", Access: viewer, To: "/settings/logins/host-keys"},
		{From: "/settings/attacks", Access: viewer, To: "/settings/content#sources"},
		{From: "/attacks/changes", Access: viewer, Find: s.changesMoved},
		{From: "/detections", Access: viewer, To: "/settings/content/checks"},
		{From: "/detections/export", Access: viewer, Find: s.dataMoved("checks")},
		{From: "/detections/quality", Access: viewer, To: "/settings/content/checks?quality=unread"},
		{From: "/detections/quality/export", Access: viewer, Find: s.dataMoved("cannot-read")},
		{From: "/detections/{id}", Access: viewer, To: "/settings/content/checks/{id}"},
		{From: "/detections/{id}/runs", Access: viewer, To: "/settings/content/checks/{id}#machines"},
		{From: "/review", Access: reviewer, To: "/settings/content/checks?st=wait"},
		{From: "/review/{id}", Access: reviewer, To: "/settings/content/review/{id}"},
		{From: "/own-reports", Access: viewer, To: "/settings/content/links"},
		{From: "/own-reports/new", Access: operator, To: "/settings/content/links/new"},
		{From: "/own-reports/import", Access: operator, To: "/settings/content/links/import"},
		{From: "/own-reports/{id}", Access: operator, To: "/settings/content/links/{id}"},
		{From: "/settings/teams", Access: admin, To: "/settings/users#teams"},
		{From: "/settings/tokens", Access: admin, To: "/settings/api"},
		{From: "/settings/walls", Access: admin, To: "/settings/api#screens"},
		{From: "/settings/log", Access: admin, To: "/settings/logs?of=console"},
		{From: "/account/appearance", Access: viewer, To: "/account#look"},
	}
}
