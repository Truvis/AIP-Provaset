package web

import (
	"strings"

	"provaset/internal/console/core"
)

// Descriptions of the parameters of the lists in this file.
var (
	taskParameters = []string{
		"state: todo, in_progress, waiting, done, accepted, gone or cancelled. Repeat it for several. Tasks that ended are there for 14 days",
		"who: mine, team for those of the own teams, or nobody",
		"user: the id of a person",
		"team: the id of a team",
		"kev: true or false, whether attackers use a flaw that it ends",
		"overdue: true for tasks past their date",
		"not_fixed: true for tasks that a scan has sent back",
		"due_within: due in less than so many days, or late",
		"machine: the id of a machine. Only what is still to do there",
		"fix: the key of a group of /fixes",
		"q: a part of the title, the package or the assignee",
		"ended_within: how many days back ended tasks are listed",
	}
	activityParameters = []string{
		"kind: " + strings.Join(strs(core.ActivityKinds()), ", ") + ". Repeat it for several. sign_in is for admin and auditor, discovery for operator",
		"scan_kind: ssh, web, offline or access. Repeat it for several",
		"problems: true for what somebody should look at",
		"mine: true for what concerns the user: done by them, about what they watch, or on a machine of their teams",
		"who: the id of a person",
		"machine: the id of a machine",
		"tag: a tag of machines",
		"owner: an owner of machines",
		"days: the length of the period, 1 to 92. The usual one is 14",
		"to: the end of the period, a day or a time. Without it now",
	}
	linkParameters = []string{
		"target_kind: cve, product, technique or tag",
		"target: a CVE, a package, a technique or a tag",
		"kind: report, ticket, hunt, playbook or advisory",
		"q: a part of the title, the target or the owner",
		"old: true for links whose day for a review has passed",
	}
	onParameters = []string{"on: finding, task, exception or machine", "id: the id of it"}
)

// workRoutes are the parts of the API for work, activity, groups, the start
// pages and the appearance (docs/CONSOLE_NEXT.md). What a contributor may do
// ends at the own teams. The services decide that: the table cannot.
func (s *Server) workRoutes() []Route {
	return []Route{
		{Method: get, Pattern: "/api/v1/start", Access: viewer, Handler: s.answer(s.apiStart),
			Doc: Doc{Summary: "A start page: the blocks of a view with their numbers. The same block has the same numbers in every view", Query: []string{"view: management, programme, security, work or audit. Without it the one that the user starts with",
				"tag: a tag of machines, for the whole page", "owner: an owner, for the whole page", "team: the id of a team, for the whole page", "group: owner, unit, system or tag, for the board and the groups", "block: a block by its name. Repeat it for several. Without it those of the view"}, Answer: core.StartPage{}}},
		{Method: get, Pattern: "/api/v1/board", Access: viewer, Handler: s.answer(s.apiBoard),
			Doc: Doc{Summary: "Every enabled machine with its worst state, in groups. Above 1,500 machines the groups have numbers only", Query: []string{"group: owner, unit, system or tag", "tag: a tag of machines", "owner: an owner of machines"}, Answer: core.Board{}}},
		{Method: get, Pattern: "/api/v1/findings/groups", Access: viewer, Handler: s.answer(s.apiFindingGroups),
			Doc: Doc{Summary: "Open findings in groups of one or two levels, the most urgent group first. A group whose machines were not checked is there although it is empty",
				Query: parameters([]string{"group: " + strings.Join(strs(core.GroupBys()), ", "), "then: the second level, another one of these", "open: the key of a group that shows what is in it. Repeat it for several, or give it empty for none. Without it all are open when there are at most 10",
					"first: how many findings each innermost open group brings along, 0 to 10"}, findingParameters, pageParameters), Answer: core.GroupedFindings{}}},

		{Method: get, Pattern: "/api/v1/tasks", Access: viewer, Handler: s.answer(s.apiTasks),
			Doc: Doc{Summary: "List tasks", Query: parameters(taskParameters, []string{"sort: urgency, due, created or title"}, pageParameters), Answer: core.List[core.Task]{}}},
		{Method: post, Pattern: "/api/v1/tasks", Access: operator, Handler: s.answer(s.apiCreateTasks),
			Doc: Doc{Summary: "Make a task for each update that ends one of the findings, or one for each update and owner. What an open task has already is left out", Body: NewTasksBody{}, Answer: TasksMade{}, Status: 201}},
		{Method: post, Pattern: "/api/v1/tasks/plan", Access: operator, Handler: s.answer(s.apiPlanTasks),
			Doc: Doc{Summary: "What making tasks would do. Nothing is stored", Body: NewTasksBody{}, Answer: core.TaskPlan{}}},
		{Method: get, Pattern: "/api/v1/tasks/board", Access: viewer, Handler: s.answer(s.apiTaskBoard),
			Doc: Doc{Summary: "The four columns with their first 50 tasks. Only a scan puts one into the last column", Query: taskParameters, Answer: core.TaskBoard{}}},
		{Method: get, Pattern: "/api/v1/tasks/calendar", Access: viewer, Handler: s.taskCalendar,
			Doc: Doc{Summary: "The dates of open tasks as an iCalendar file, or one window for all of them", Query: parameters([]string{"task: the id of one task", "from: the start of a window, a time", "minutes: the length of the window"}, taskParameters), File: "text/calendar"}},
		{Method: get, Pattern: "/api/v1/tasks/{id}", Access: viewer, Handler: s.answer(s.apiTask), Doc: Doc{Summary: "One task with its machines", Answer: core.TaskDetail{}}},
		{Method: patch, Pattern: "/api/v1/tasks/{id}", Access: contributor, Handler: s.answer(s.apiChangeTask),
			Doc: Doc{Summary: "Move, take, give away, date or cancel a task. Nobody can set it to done", Body: TaskBody{}, Answer: core.TaskDetail{}}},
		{Method: get, Pattern: "/api/v1/tasks/{id}/history", Access: viewer, Handler: s.answer(s.apiTaskHistory), Doc: Doc{Summary: "What happened to a task, the last change first", Query: pageParameters, Answer: core.List[core.TaskEvent]{}}},
		{Method: post, Pattern: "/api/v1/tasks/{id}/machines", Access: operator, Handler: s.answer(s.apiGrowTask), Doc: Doc{Summary: "Take in machines that need the same update", Body: MachineIDsBody{}, Answer: core.TaskDetail{}}},
		{Method: post, Pattern: "/api/v1/tasks/{id}/check", Access: contributor, Handler: s.answer(s.apiCheckTask),
			Doc: Doc{Summary: "Scan the machines of a task that nothing has proven yet. A contributor can check those of the own teams only", Answer: core.Scan{}, Status: 201}},

		{Method: get, Pattern: "/api/v1/comments", Access: viewer, Handler: s.answer(s.apiComments), Doc: Doc{Summary: "The comments on something, the oldest first", Query: parameters(onParameters, pageParameters), Answer: core.List[core.Comment]{}}},
		{Method: post, Pattern: "/api/v1/comments", Access: contributor, Handler: s.answer(s.apiAddComment), Doc: Doc{Summary: "Write a comment. @name tells a person or a team", Body: CommentBody{}, Answer: core.CommentResult{}, Status: 201}},
		{Method: patch, Pattern: "/api/v1/comments/{id}", Access: contributor, Handler: s.answer(s.apiEditComment), Doc: Doc{Summary: "Correct an own comment, for ten minutes", Body: TextBody{}, Answer: core.CommentResult{}}},
		{Method: remove, Pattern: "/api/v1/comments/{id}", Access: admin, Handler: s.answer(s.apiRemoveComment), Doc: Doc{Summary: "Take the text of a comment out for good. A mark stays", Status: 204}},

		{Method: get, Pattern: "/api/v1/for-me", Access: viewer, Handler: s.answer(s.apiForMe), Doc: Doc{Summary: "Tasks, questions and news of the user", Query: pageParameters, Answer: core.ForMe{}}},
		{Method: get, Pattern: "/api/v1/for-me/count", Access: viewer, Live: true, Handler: s.answer(s.apiForMeCount), Doc: Doc{Summary: "The number for the header, for polling", Answer: core.ForMeCount{}}},
		{Method: post, Pattern: "/api/v1/for-me/read", Access: viewer, Handler: s.answer(s.apiReadForMe), Doc: Doc{Summary: "Mark news as read. No ids means all", Body: IDsBody{}, Answer: Changed{}}},
		{Method: get, Pattern: "/api/v1/watches", Access: viewer, Handler: s.answer(s.apiWatches), Doc: Doc{Summary: "What the user watches", Answer: core.List[core.Watch]{}}},
		{Method: post, Pattern: "/api/v1/watches", Access: viewer, Handler: s.answer(s.apiWatch), Doc: Doc{Summary: "Begin or stop to watch a finding, a task, a machine, a CVE or a saved view", Body: WatchBody{}, Status: 204}},

		{Method: get, Pattern: "/api/v1/requests", Access: viewer, Handler: s.answer(s.apiRequests), Doc: Doc{Summary: "Open questions about a date or an owner", Query: []string{"answered: true for those answered in the last 30 days too"}, Answer: core.List[core.Request]{}}},
		{Method: post, Pattern: "/api/v1/requests", Access: viewer, Handler: s.answer(s.apiAsk), Doc: Doc{Summary: "Ask a team for a date, or the operators for an owner. It changes no finding, and the same question can be asked once a day", Body: core.NewRequest{}, Answer: core.Request{}, Status: 201}},
		{Method: patch, Pattern: "/api/v1/requests/{id}", Access: contributor, Handler: s.answer(s.apiAnswerRequest), Doc: Doc{Summary: "Answer a question", Body: AnswerBody{}, Answer: core.Request{}}},
		{Method: post, Pattern: "/api/v1/owners", Access: operator, Handler: s.answer(s.apiNameOwner), Doc: Doc{Summary: "Give machines without an owner to somebody. Machines of the filter that have one keep it", Body: OwnerBody{}, Answer: core.OwnerNamed{}}},

		{Method: get, Pattern: "/api/v1/teams", Access: viewer, Handler: s.answer(s.apiTeams), Doc: Doc{Summary: "List teams", Query: []string{"mine: true for the own ones"}, Answer: core.List[core.Team]{}}},
		{Method: post, Pattern: "/api/v1/teams", Access: admin, Handler: s.answer(s.apiCreateTeam), Doc: Doc{Summary: "Add a team", Body: core.TeamInput{}, Answer: core.Team{}, Status: 201}},
		{Method: get, Pattern: "/api/v1/teams/{id}", Access: viewer, Handler: s.answer(s.apiTeam), Doc: Doc{Summary: "One team", Answer: core.Team{}}},
		{Method: patch, Pattern: "/api/v1/teams/{id}", Access: admin, Handler: s.answer(s.apiChangeTeam), Doc: Doc{Summary: "Replace name, members, owners, tags and destination of a team", Body: core.TeamInput{}, Answer: core.Team{}}},
		{Method: remove, Pattern: "/api/v1/teams/{id}", Access: admin, Handler: s.answer(s.apiDeleteTeam), Doc: Doc{Summary: "Delete a team. Its tasks stay and have nobody then", Status: 204}},
		{Method: get, Pattern: "/api/v1/assignees", Access: viewer, Handler: s.answer(s.apiAssignees), Doc: Doc{Summary: "The people and teams that work can be given to", Answer: core.Assignable{}}},

		{Method: get, Pattern: "/api/v1/activity", Access: viewer, Handler: s.answer(s.apiActivity),
			Doc: Doc{Summary: "What happened, as events that a person would tell. A scan that opens 1,200 findings is one entry", Query: parameters(activityParameters, pageParameters), Answer: core.ActivityPage{}}},
		{Method: get, Pattern: "/api/v1/activity/export", Access: viewer, Handler: s.activityExport,
			Doc: Doc{Summary: "The same as a file", Query: parameters([]string{"format: csv, xlsx or json"}, activityParameters), File: "text/csv"}},

		{Method: get, Pattern: "/api/v1/views", Access: viewer, Handler: s.answer(s.apiViews), Doc: Doc{Summary: "The standard views, the saved ones and the pins of the user", Answer: ViewsAnswer{}}},
		{Method: post, Pattern: "/api/v1/views", Access: viewer, Handler: s.answer(s.apiSaveView), Doc: Doc{Summary: "Save a view, or change an own one. Sharing needs operator", Body: ViewBody{}, Answer: core.SavedFilter{}, Status: 201}},
		{Method: remove, Pattern: "/api/v1/views/{id}", Access: viewer, Handler: s.answer(s.apiDeleteView), Doc: Doc{Summary: "Delete an own view", Status: 204}},
		{Method: post, Pattern: "/api/v1/views/pins", Access: viewer, Handler: s.answer(s.apiSetPins), Doc: Doc{Summary: "Replace the pinned views, at most 8", Body: PinsBody{}, Answer: core.List[core.PinnedView]{}}},

		{Method: get, Pattern: "/api/v1/appearance", Access: viewer, Handler: s.answer(s.apiAppearance), Doc: Doc{Summary: "How pages look for the user", Answer: core.AppearanceState{}}},
		{Method: patch, Pattern: "/api/v1/appearance", Access: viewer, Handler: s.answer(s.apiChooseAppearance), Doc: Doc{Summary: "Change it. An empty text goes back to what the organisation has", Body: core.AppearanceChange{}, Answer: core.AppearanceState{}}},
		{Method: get, Pattern: "/api/v1/appearance/organisation", Access: viewer, Handler: s.answer(s.apiOrganisationAppearance), Doc: Doc{Summary: "The appearance that an admin has set for everybody", Answer: core.OrganisationAppearance{}}},
		{Method: post, Pattern: "/api/v1/appearance/organisation", Access: admin, Handler: s.answer(s.apiSetOrganisationAppearance), Doc: Doc{Summary: "Set it", Body: OrganisationBody{}, Answer: core.OrganisationAppearance{}}},
		{Method: get, Pattern: "/api/v1/appearance/colour", Access: admin, Handler: s.answer(s.apiCheckColour), Doc: Doc{Summary: "What a colour would do. Nothing is stored", Query: []string{"colour: six digits such as A3161C"}, Answer: core.ColourCheck{}}},

		{Method: get, Pattern: "/api/v1/intel-links", Access: viewer, Handler: s.answer(s.apiLinks), Doc: Doc{Summary: "Links to reports of the organisation, the newest first", Query: parameters(linkParameters, pageParameters), Answer: core.List[core.OwnReport]{}}},
		{Method: post, Pattern: "/api/v1/intel-links", Access: operator, Handler: s.answer(s.apiSaveLinks),
			Doc: Doc{Summary: "Add or change up to 1,000 links, all or none. A known external_id for the same target changes that link. TLP:RED is refused", Body: LinksBody{}, Answer: LinksAnswer{}, Status: 201}},
		{Method: get, Pattern: "/api/v1/intel-links/for", Access: viewer, Handler: s.answer(s.apiLinksFor), Doc: Doc{Summary: "The links that belong to a flaw, a product or a tag, each with the reason", Query: []string{"cve: a CVE. Repeat it for several", "product: a package. Repeat it for several", "tag: a tag of machines. Repeat it for several"}, Answer: core.LinkedReports{}}},
		{Method: post, Pattern: "/api/v1/intel-links/delete", Access: operator, Handler: s.answer(s.apiDeleteLinks), Doc: Doc{Summary: "Delete links", Body: IDsBody{}, Answer: Changed{}}},
		{Method: post, Pattern: "/api/v1/intel-links/import", Access: operator, MaxBody: ImportMaxBody, Handler: s.answer(s.apiImportLinks),
			Doc: Doc{Summary: "Read links from CSV text with the columns " + strings.Join(core.OwnReportColumns(), ", ") + ". A target is a CVE, a technique, product:name or tag:name. Without store it says what would happen", Body: ImportLinksBody{}, Answer: ImportLinksAnswer{}}},
		{Method: get, Pattern: "/api/v1/intel-links/settings", Access: viewer, Handler: s.answer(s.apiLinkSettings), Doc: Doc{Summary: "The usual handling label and the name of the team", Answer: core.OwnReportSettings{}}},
		{Method: post, Pattern: "/api/v1/intel-links/settings", Access: admin, Handler: s.answer(s.apiSetLinkSettings), Doc: Doc{Summary: "Set them", Body: core.OwnReportSettings{}, Answer: core.OwnReportSettings{}}},
	}
}

// lookRoutes are files and answers that no page is needed for.
func (s *Server) lookRoutes() []Route {
	return []Route{
		// The colours of the organisation. The login needs them, and they hold
		// nothing else.
		{Method: get, Pattern: "/appearance/{file}", Access: Public, Handler: s.organisationStyle},
		// A wall screen shows its key instead of a session. No role comes out of
		// it: Walls.Screen is the only thing that reads the key.
		{Method: get, Pattern: "/wall/data", Access: Public, Live: true, Handler: s.wallData},
		{Method: get, Pattern: "/wall/open", Access: Public, Handler: s.wallOpen},
		{Method: get, Pattern: "/tasks/calendar", Access: viewer, Handler: s.taskCalendar},
		{Method: get, Pattern: "/activity/export", Access: viewer, Handler: s.activityExport},
	}
}

// comingRoutes are pages that are not built yet, with the roles that they will
// need. Each answers "not built yet" after the same checks as any other page.
// The one who builds a page fills in the handler and moves the line into the
// file of its area. TestEveryRouteIsBuilt has the same list.
func (s *Server) comingRoutes() []Route {
	return append([]Route{
		{Method: get, Pattern: "/activity", Access: viewer},
		{Method: get, Pattern: "/tasks", Access: viewer}, // ?as=board
		{Method: get, Pattern: "/tasks/new", Access: operator},
		{Method: post, Pattern: "/tasks", Access: operator},
		{Method: get, Pattern: "/tasks/{id}", Access: viewer},
		{Method: post, Pattern: "/tasks/{id}", Access: contributor}, // state, assignee, date, ticket
		{Method: post, Pattern: "/tasks/{id}/machines", Access: operator},
		{Method: post, Pattern: "/tasks/{id}/check", Access: contributor},
		{Method: get, Pattern: "/for-me", Access: viewer},
		{Method: post, Pattern: "/for-me/read", Access: viewer},
		{Method: post, Pattern: "/watches", Access: viewer},
		{Method: post, Pattern: "/comments", Access: contributor},
		{Method: post, Pattern: "/comments/{id}", Access: contributor},
		{Method: post, Pattern: "/comments/{id}/remove", Access: admin},
		{Method: post, Pattern: "/requests", Access: viewer},
		{Method: post, Pattern: "/requests/{id}", Access: contributor},
		{Method: post, Pattern: "/owners", Access: operator},
		{Method: post, Pattern: "/filters/pins", Access: viewer},
		{Method: get, Pattern: "/account/appearance", Access: viewer},
		{Method: post, Pattern: "/account/appearance", Access: viewer},
		{Method: get, Pattern: "/settings/appearance", Access: admin},
		{Method: post, Pattern: "/settings/appearance", Access: admin},
		{Method: get, Pattern: "/settings/teams", Access: admin},
		{Method: post, Pattern: "/settings/teams", Access: admin},
		{Method: get, Pattern: "/settings/teams/{id}", Access: admin},
		{Method: post, Pattern: "/settings/teams/{id}", Access: admin},
		{Method: post, Pattern: "/settings/teams/{id}/delete", Access: admin},
		{Method: get, Pattern: "/settings/walls", Access: admin},
		{Method: post, Pattern: "/settings/walls", Access: admin, Proof: true},
		{Method: post, Pattern: "/settings/walls/{id}/revoke", Access: admin},
		{Method: get, Pattern: "/wall", Access: Public},
		{Method: get, Pattern: "/own-reports", Access: viewer},
		{Method: get, Pattern: "/own-reports/new", Access: operator},
		{Method: post, Pattern: "/own-reports", Access: operator},
		{Method: get, Pattern: "/own-reports/import", Access: operator},
		{Method: post, Pattern: "/own-reports/import", Access: operator, MaxBody: ImportMaxBody},
		{Method: post, Pattern: "/own-reports/{id}", Access: operator},
		{Method: post, Pattern: "/own-reports/{id}/delete", Access: operator},
		{Method: get, Pattern: "/reports/builder", Access: operator},
		{Method: post, Pattern: "/reports/builder", Access: operator, MaxBody: BuilderMaxBody},
		{Method: get, Pattern: "/reports/basket", Access: operator},
		{Method: get, Pattern: "/logs", Access: viewer},                        // ?group=kind, detection, cause or machine
		{Method: get, Pattern: "/logs/{id}", Access: viewer},                   // a search or a content update
		{Method: get, Pattern: "/scans/{id}/machines/{n}/log", Access: viewer}, // ?lines=all
		{Method: get, Pattern: "/scans/{id}/machines/{n}/facts", Access: operator},
		{Method: get, Pattern: "/scans/{id}/machines/{n}/bundle", Access: operator},
		{Method: get, Pattern: "/machines/{id}/why", Access: viewer}, // ?cve=
		{Method: post, Pattern: "/machines/{id}/log-level", Access: operator},
		{Method: get, Pattern: "/detections/{id}/runs", Access: viewer},
		{Method: get, Pattern: "/settings/log", Access: admin},
		{Method: post, Pattern: "/settings/log", Access: admin},
	}, comingAttackPages()...)
}
