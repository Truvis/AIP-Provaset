package web

import "slices"

// settingRoutes are the area Settings with its twelve entries, and what was a page of
// its own before: discovery, logins and keys, the detections and their review, links to
// own reports, brands of reports, tokens and wall screens. Services: Users, Teams,
// Tokens, Content, Targets, Reports, Destinations, Audit, Discovery, Credentials,
// HostKeys, Machines, Reviews, OwnReports, Walls.
//
// The pages still show the old templates in the new frame. A form posts to the address
// that it had: these addresses go together with the template that uses them.
func (s *Server) settingRoutes() []Route {
	return slices.Concat(s.settingsOfConsole(), s.settingsOfLogins(), s.settingsOfChecks())
}

func (s *Server) settingsOfConsole() []Route {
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

		{Method: get, Pattern: "/settings/api", Access: admin, Handler: s.tokenList},
		{Method: post, Pattern: "/settings/tokens", Access: admin, Proof: true, Handler: s.tokenCreate},
		// Taking a right away needs no proof: it must be quick.
		{Method: post, Pattern: "/settings/tokens/{id}/revoke", Access: admin, Handler: s.tokenRevoke},

		{Method: get, Pattern: "/settings/content", Access: viewer, Handler: s.contentState},
		{Method: post, Pattern: "/settings/content/pull", Access: operator, Handler: s.contentPull},
		// Unusual input for the program with the flaw takes a fresh proof. Switching it off must be quick.
		{Method: post, Pattern: "/settings/content/tests", Access: admin, Proof: true, Handler: s.testsTouchOn},
		{Method: post, Pattern: "/settings/content/tests/off", Access: admin, Handler: s.testsTouchOff},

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
		{Method: get, Pattern: "/settings/content/sources", Access: viewer, Handler: s.attackData},
		{Method: post, Pattern: "/settings/attacks", Access: admin, Handler: s.attackDataSet},
		{Method: get, Pattern: "/settings/content/changes", Access: viewer, Handler: s.attackChanges}, // ?cve=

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

		{Method: get, Pattern: "/settings/api/screens", Access: admin, Handler: s.wallList},
		{Method: post, Pattern: "/settings/walls", Access: admin, Proof: true, Handler: s.wallCreate},
		{Method: post, Pattern: "/settings/walls/{id}/revoke", Access: admin, Handler: s.wallRevoke},
	}
}

// settingsOfLogins are "Discovery" and "Logins and keys".
func (s *Server) settingsOfLogins() []Route {
	return []Route{
		{Method: get, Pattern: "/settings/discovery", Access: operator, Handler: s.discoveryShow},
		{Method: get, Pattern: "/settings/discovery/{id}", Access: operator, Handler: s.discoveryRun},
		{Method: post, Pattern: "/discovery", Access: operator, Handler: s.discoveryStart},
		{Method: post, Pattern: "/discovery/{id}/cancel", Access: operator, Handler: s.discoveryCancel},
		{Method: post, Pattern: "/discovery/take-back", Access: operator, Handler: s.discoveryTakeBack}, // an address that was left out
		{Method: post, Pattern: "/discovery/{id}/leave-out", Access: operator, Handler: s.discoveryLeave},
		{Method: post, Pattern: "/discovery/{id}/add", Access: operator, Handler: s.discoveryAdd}, // picked hosts become machines

		{Method: get, Pattern: "/settings/logins", Access: operator, Handler: s.credentialsShow},
		{Method: get, Pattern: "/settings/logins/new", Access: admin, Handler: s.credentialNew},
		{Method: get, Pattern: "/settings/logins/import", Access: admin, Handler: s.credentialImport},
		{Method: get, Pattern: "/settings/logins/{id}", Access: operator, Handler: s.credentialShow},
		{Method: post, Pattern: "/credentials/generate", Access: admin, Proof: true, Handler: s.credentialGenerate},
		{Method: post, Pattern: "/credentials/import", Access: admin, Proof: true, Handler: s.credentialImportPost},
		{Method: post, Pattern: "/credentials/{id}/delete", Access: admin, Proof: true, Handler: s.credentialDelete},

		// "Login refused" and "Host keys to confirm" are parts of /settings/logins as soon
		// as that is built.
		{Method: get, Pattern: "/settings/logins/refused", Access: viewer, Handler: s.accessShow},
		{Method: get, Pattern: "/settings/logins/refused/{id}", Access: viewer, Handler: s.machineAccessShow},
		{Method: post, Pattern: "/access/check", Access: operator, Handler: s.accessCheck}, // repeats the access check of many machines
		{Method: post, Pattern: "/access/acknowledge", Access: operator, Handler: s.accessAcknowledge},
		{Method: post, Pattern: "/access/ask", Access: operator, Handler: s.accessAsk}, // each owner gets the list of the own machines
		{Method: get, Pattern: "/settings/logins/host-keys", Access: viewer, Handler: s.hostKeyList},
		{Method: get, Pattern: "/settings/logins/host-keys/{id}", Access: viewer, Handler: s.hostKeyShow}, // the id is that of the machine
		{Method: post, Pattern: "/host-keys/approve", Access: operator, Handler: s.hostKeysApprove},       // several first keys at once
		{Method: post, Pattern: "/host-keys/compare", Access: operator, Handler: s.hostKeysCompare},
		{Method: post, Pattern: "/host-keys/{id}/compare", Access: operator, Handler: s.hostKeyCompare},
		{Method: post, Pattern: "/host-keys/{id}/approve", Access: operator, Handler: s.hostKeyApprove},
		{Method: post, Pattern: "/host-keys/{id}/approve-changed", Access: admin, Proof: true, Handler: s.hostKeyApproveChanged},
		{Method: post, Pattern: "/host-keys/{id}/reject", Access: operator, Handler: s.hostKeyReject},
	}
}

// settingsOfChecks are what stands below "Detection content": the checks, their review and
// the links to own reports.
func (s *Server) settingsOfChecks() []Route {
	return []Route{
		{Method: get, Pattern: "/settings/content/checks", Access: viewer, Handler: s.detections},
		{Method: get, Pattern: "/settings/content/checks/quality", Access: viewer, Handler: s.quality},
		{Method: get, Pattern: "/settings/content/checks/{id}", Access: viewer, Handler: s.detectionShow},
		{Method: get, Pattern: "/settings/content/checks/{id}/runs", Access: viewer, Handler: s.detectionRuns},
		{Method: get, Pattern: "/detections/quality/export", Access: viewer, Handler: s.qualityFile}, // ?list=detections or packages

		{Method: get, Pattern: "/settings/content/review", Access: reviewer, Handler: s.reviewList},
		{Method: get, Pattern: "/settings/content/review/{id}", Access: reviewer, Handler: s.reviewShow},
		{Method: post, Pattern: "/review/{id}/evaluate", Access: reviewer, Handler: s.reviewEvaluate}, // reads a machine now, stores nothing
		{Method: post, Pattern: "/review/{id}", Access: reviewer, Handler: s.reviewDecide},            // approve or reject

		{Method: get, Pattern: "/settings/content/links", Access: viewer, Handler: s.ownReportList},
		{Method: get, Pattern: "/settings/content/links/new", Access: operator, Handler: s.ownReportNew},
		{Method: get, Pattern: "/settings/content/links/import", Access: operator, Handler: s.ownImport},
		{Method: get, Pattern: "/settings/content/links/{id}", Access: operator, Handler: s.ownReportEdit},
		{Method: post, Pattern: "/own-reports", Access: operator, Handler: s.ownReportCreate},
		{Method: post, Pattern: "/own-reports/selection", Access: operator, Handler: s.ownReportSelection},
		{Method: post, Pattern: "/own-reports/import", Access: operator, MaxBody: ImportMaxBody, Handler: s.ownImportPost},
		{Method: post, Pattern: "/own-reports/{id}", Access: operator, Handler: s.ownReportChange},
		{Method: post, Pattern: "/own-reports/{id}/delete", Access: operator, Handler: s.ownReportDelete},
	}
}

// settingsMoved are the addresses of this area before design A.
func (s *Server) settingsMoved() []Moved {
	return []Moved{
		{From: "/discovery", Access: operator, To: "/settings/discovery"},
		{From: "/discovery/{id}", Access: operator, To: "/settings/discovery/{id}"},
		{From: "/credentials", Access: operator, To: "/settings/logins"},
		{From: "/credentials/new", Access: admin, To: "/settings/logins/new"},
		{From: "/credentials/import", Access: admin, To: "/settings/logins/import"},
		{From: "/credentials/{id}", Access: operator, To: "/settings/logins/{id}"},
		{From: "/access", Access: viewer, To: "/settings/logins/refused"},
		{From: "/host-keys", Access: viewer, To: "/settings/logins/host-keys"},
		{From: "/settings/attacks", Access: viewer, To: "/settings/content/sources"},
		{From: "/attacks/changes", Access: viewer, To: "/settings/content/changes"},
		{From: "/detections", Access: viewer, To: "/settings/content/checks"},
		{From: "/detections/export", Access: viewer, Find: s.dataMoved("checks")},
		{From: "/detections/quality", Access: viewer, To: "/settings/content/checks/quality"},
		{From: "/detections/{id}", Access: viewer, To: "/settings/content/checks/{id}"},
		{From: "/detections/{id}/runs", Access: viewer, To: "/settings/content/checks/{id}/runs"},
		{From: "/review", Access: reviewer, To: "/settings/content/review"},
		{From: "/review/{id}", Access: reviewer, To: "/settings/content/review/{id}"},
		{From: "/own-reports", Access: viewer, To: "/settings/content/links"},
		{From: "/own-reports/new", Access: operator, To: "/settings/content/links/new"},
		{From: "/own-reports/import", Access: operator, To: "/settings/content/links/import"},
		{From: "/own-reports/{id}", Access: operator, To: "/settings/content/links/{id}"},
		{From: "/settings/tokens", Access: admin, To: "/settings/api"},
		{From: "/settings/walls", Access: admin, To: "/settings/api/screens"},
	}
}
