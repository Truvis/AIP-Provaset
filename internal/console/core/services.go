package core

// Services is everything the pages and the JSON API can call. The console
// fills it in internal/console/wire.go. docs/CONSOLE_API.md says who
// implements which field.
type Services struct {
	Setup        Setup
	Auth         Auth
	Users        Users
	Tokens       Tokens
	Machines     Machines
	Credentials  Credentials
	HostKeys     HostKeys
	Scans        Scans
	Schedules    Schedules
	Findings     Findings
	Exceptions   Exceptions
	Targets      Targets
	SavedFilters SavedFilters
	Content      Content
	Reviews      Reviews
	Reports      Reports
	Discoveries  Discoveries
	Destinations Destinations
	Audit        Audit
	Dashboard    Dashboard
	Appearances  Appearances
	Teams        Teams
	Tasks        Tasks
	Comments     Comments
	Inbox        Inbox
	Requests     Requests
	Groups       Groups
	Activity     Activity
	Start        Start
	Walls        Walls
	OwnReports   OwnReports
	Attacks      Attacks
	Logs         Logs
	// InUse is what machines run and what of it is in use.
	InUse InUse
	// Vulnerabilities is the area with one row for each thing to fix (design A).
	Vulnerabilities Vulnerabilities
}

// NewUnimplementedServices returns services that all answer with an error of
// code not_implemented. The console starts from it and replaces what is
// built.
func NewUnimplementedServices() Services {
	return Services{
		Setup:           UnimplementedSetup{},
		Auth:            UnimplementedAuth{},
		Users:           UnimplementedUsers{},
		Tokens:          UnimplementedTokens{},
		Machines:        UnimplementedMachines{},
		Credentials:     UnimplementedCredentials{},
		HostKeys:        UnimplementedHostKeys{},
		Scans:           UnimplementedScans{},
		Schedules:       UnimplementedSchedules{},
		Findings:        UnimplementedFindings{},
		Exceptions:      UnimplementedExceptions{},
		Targets:         UnimplementedTargets{},
		SavedFilters:    UnimplementedSavedFilters{},
		Content:         UnimplementedContent{},
		Reviews:         UnimplementedReviews{},
		Reports:         UnimplementedReports{},
		Discoveries:     UnimplementedDiscoveries{},
		Destinations:    UnimplementedDestinations{},
		Audit:           UnimplementedAudit{},
		Dashboard:       UnimplementedDashboard{},
		Appearances:     UnimplementedAppearances{},
		Teams:           UnimplementedTeams{},
		Tasks:           UnimplementedTasks{},
		Comments:        UnimplementedComments{},
		Inbox:           UnimplementedInbox{},
		Requests:        UnimplementedRequests{},
		Groups:          UnimplementedGroups{},
		Activity:        UnimplementedActivity{},
		Start:           UnimplementedStart{},
		Walls:           UnimplementedWalls{},
		OwnReports:      UnimplementedOwnReports{},
		Attacks:         UnimplementedAttacks{},
		Logs:            UnimplementedLogs{},
		Vulnerabilities: UnimplementedVulnerabilities{},
		InUse:           UnimplementedInUse{},
	}
}
