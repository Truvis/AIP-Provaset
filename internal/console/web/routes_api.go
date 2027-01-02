package web

import (
	"strings"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// Descriptions of parameters that several lists have.
var (
	pageParameters = []string{
		"cursor: the value of next of the page before. Empty for the first page",
		"limit: rows of a page, 1 to 200. The usual number is 50",
	}
	vulnParameters = []string{
		"sev: critical, high, medium, low, info or unknown. Repeat it for several",
		"ans: whether it applies here: yes, not_checked, only_if, protected or not_in_use. Repeat it for several",
		"kind: update, setting, or waits for what has no update yet. Repeat it for several",
		"who: the id of a person or a team, me or nobody. Repeat it for several",
		"st: open, in_progress, accepted, false_alarm or fixed. Repeat it for several. Without it open and in_progress count",
		"more: attacked or late. Repeat it for both",
		"machine: the id of a machine",
		"owner: an owner of machines",
		"tag: a tag of machines",
		"q: a part of the name, the package or a CVE number",
		"page: a page of 25, from 1",
	}
	flawParameters = []string{
		"sev: as in the list, for the CVEs",
		"ans: as in the list, for the CVEs, or all. Without it the CVEs with the most urgent answer are listed",
		"more: attacked, for the CVEs",
		"in: a part of the number or the title of a CVE",
		"page: a page of ten CVEs, from 1",
		"machines: a page of ten machines, from 1",
	}
	findingParameters = []string{
		"state: open, accepted, false_alarm, resolved or retired. Repeat it for several. Without it every state counts",
		"verdict: a verdict, also exposed_by_version, which exposed leaves out. Repeat it for several",
		"priority: critical, high, medium, low or none. Repeat it for several",
		"machine: the id of a machine. Repeat it for several",
		"tag: a tag of machines. Repeat it for several",
		"owner: an owner. Repeat it for several. An empty value means findings without one",
		"work: none, in_progress or reported_fixed. Repeat it for several",
		"detection: the id of a detection, for example a CVE",
		"fix: the key of a group of /fixes",
		"fix_kind: update, subscription, setting, restart, release, no_fix, other_build, newer_version, live_patch, disputed or unknown. Repeat it for several",
		"ans: whether the flaw applies on the machine: " + strings.Join(strs(model.Answers()), ", ") + ". Repeat it for several",
		"use: what the machine does with the thing that the flaw is in: " + strings.Join(strs(model.UseStates()), ", ") + ". Repeat it for several",
		"exception: accepted_risk or false_alarm. Repeat it for several",
		"platform: the release that the update is for, such as debian 12. Repeat it for several",
		"origin: detection, or feed for what only the version data has",
		"q: a part of the detection id, the title, the package or the machine name",
		"kev: true or false, whether at least one source says that attackers use the flaw",
		"attacks: exploited, exploit_public, none_stated or not_looked, what is known about attacks. Repeat it for several",
		"ransomware: true or false, whether ransomware is known to use the flaw",
		"own_report: true or false, whether a link of the organisation belongs to the flaw",
		"update_attacks: as attacks, the most urgent answer for the whole update that ends the finding. Repeat it for several",
		"update_task: true or false, whether the update has an open task on any machine",
		"update_restart: machine, service or not_known, what has to start again after the update. Repeat it for several",
		"in_task: true or false, whether an open task takes care of the finding on its machine",
		"reviewed: true or false, whether a person has read the detection",
		"internet: yes, no or unknown, whether the machine can be reached from the internet",
		"checked: true or false, whether the last scan of the machine looked at it. A failed scan did not",
		"not_checked: true or false, whether the last scan could not check it",
		"overdue: true for findings past their due date",
		"no_due: true for findings without a due date",
		"due_within: due in less than so many days, or late",
		"due_before: a day or a time",
		"due_met: true or false, for closed ones that had a due date",
		"seen_since: a day or a time",
		"opened_since: a day or a time",
		"opened_within: opened in the last so many days",
		"opened_before: open for more than so many days",
		"closed_since: a day or a time",
		"closed_before: a day or a time, the first one that is not in the period",
		"closed_within: closed in the last so many days",
		"resolution: why it was closed: " + strings.Join(strs(core.Resolutions()), ", ") + ". Repeat it for several",
		"unit: a business unit, the part of a tag behind unit:. Repeat it for several. An empty value means machines without one",
		"with_tag: a tag of machines, next to tag. An empty value means machines without a tag",
		"system: the whole name of the system of a machine. Repeat it for several",
		"product: a source package on every system. Repeat it for several",
		"importance: low, normal or high, of the machine. Repeat it for several",
		"due: late, week, month, later or none. Repeat it for several",
		"opened_in: the id of the scan that opened it",
		"closed_in: the id of the scan that closed it",
		"task: the id of a task",
	}
	machineParameters = []string{
		"q: a part of the name, the address or the note",
		"kind: ssh, web or rootfs",
		"tag: a tag. An empty value means machines without one",
		"credential: the id of a key",
		"owner: an owner. An empty value means machines without one",
		"os: the whole name of a system. An empty value means machines of which it is not known",
		"unit: a business unit, the part of a tag behind unit:. An empty value means machines without one",
		"host_key: none, pending, approved, changed or rejected",
		"enabled: true or false",
		"importance: low, normal or high",
		"internet: yes, no or unknown",
		"access: full, reduced or none",
		"error: unreachable, host_key, login, timeout, platform, no_facts or other",
		"lost: the name of a fact that is not read any more",
		"read_less: true for machines that are read less well than before",
		"restart: true for machines on which a program runs since before an update",
		"problem: never_scanned or last_failed",
		"versions: how far the version data covers the machine: full, partial or none, unread where the packages could not be read, or undecided for a web server that shows no version",
		"unsupported: true for machines whose release gets no security fixes for everybody any more",
		"containers: running for machines on which containers run, into which the scans did not look, or unknown where nobody knows whether any run",
		"trouble: why there is no current answer: " + strings.Join(strs(core.Troubles()), ", "),
		"checked: true for enabled machines with a good last scan, false for enabled ones without",
		"findings: the worst that is open: " + strings.Join(strs(core.MachineFindingsKinds()), ", "),
		"added_within: added in the last so many days",
	}
	targetParameters = []string{
		"state: queued, running, completed, failed, cancelled, interrupted or skipped. Repeat it for several",
		"part: true for machines of which something could not be read",
		"used: true for machines with something exposed that attackers use. A scan that did not measure it has none",
		"was_exposed: true for machines that could not be checked and had something exposed before",
		"owner: the owner that the machine has now. An empty value means machines without one",
		"tag: a tag that the machine has now",
		"q: a part of the name",
		"slower: the scan of the machine took longer than so many seconds",
	}
	scanParameters = []string{
		"kind: scan or access",
		"state: queued, running, completed, completed_with_errors, failed, cancelled or interrupted. Repeat it for several",
		"trigger: manual, schedule or api",
		"machine: the id of a machine",
		"schedule: the id of a schedule",
		"q: a part of the name or the address of a machine in it",
		"since: a day or a time",
	}
	exceptionParameters = []string{
		"state: in_force or ended. Without it both count",
		"kind: accepted_risk or false_alarm",
		"scope: finding, tag or all",
		"detection: the id of a detection",
		"q: a part of the detection id, the title, the machine, the tag or the reason",
		"covers: true or false, whether it covers a finding now",
		"ends_within: ends in the next so many days",
		"ended_within: ended in the last so many days",
	}
	reportParameters = []string{
		"q: a part of the title, the owner, a tag or the name of a machine",
		"type: a type of report",
		"covers: all, owner, tag or machine",
		"by: the login name of who asked for it, or planned for those of a plan",
		"plan: the id of a planned report",
		"since: 7, 30 or year",
		"run: the reports of one run with a report for each owner, by the moment it began in milliseconds",
	}
	detectionParameters = []string{
		"q: a part of the id, the title or a package name",
		"severity: critical, high, medium, low or none",
		"tier: a tier code of docs/SPEC.md",
		"kev: true or false, whether CISA lists it",
		"attacks: exploited, exploit_public, none_stated or not_looked",
		"reviewed: true or false",
		"probe: true or false, whether a web address can be checked",
		"conditions: true or false, whether a setting decides",
		"platform: a platform as the list shows it",
		"found: true or false, whether a machine here has it",
		"origin: detection for those with a file of their own, feed for flaws that only version data has",
		"group: a product group of /api/v1/detections/words",
		"product: a product of /api/v1/detections/words",
		"type: a type of /api/v1/detections/words",
		"tag: a tag of /api/v1/detections/words",
	}
)

func parameters(lists ...[]string) []string {
	var out []string
	for _, l := range lists {
		out = append(out, l...)
	}
	return out
}

func sortParameters(values string) []string {
	return []string{"sort: " + values, "order: asc or desc. Each sort has a usual one"}
}

// apiRoutes are the JSON API of CONSOLE.md section 12. docs/openapi.yaml is
// made from them, and a test compares both.
//
// A change of many objects takes {"ids": [...]} with up to
// core.MaxSelection ids, or {"filter": "..."} with the query of a list.
func (s *Server) apiRoutes() []Route {
	type (
		machines   = core.List[core.Machine]
		scans      = core.List[core.Scan]
		findings   = core.List[core.Finding]
		exceptions = core.List[core.Exception]
	)
	return append([]Route{
		{Method: get, Pattern: "/api/v1/search", Access: viewer, Handler: s.answer(s.apiSearch),
			Doc: Doc{Summary: "Find machines, detections and packages", Query: []string{"q: a name, an address, a CVE or a package"}, Answer: core.SearchResult{}}},
		{Method: get, Pattern: "/api/v1/trend", Access: viewer, Handler: s.answer(s.apiTrend),
			Doc: Doc{Summary: "Open findings and checked machines for each day", Query: []string{"from: the first day. Without it the 30 days before the last one", "to: the last day. Without it today",
				"verdict: Repeat it for several", "priority: Repeat it for several", "kev: true or false", "machine: Repeat it for several", "tag: Repeat it for several", "owner: Repeat it for several"}, Answer: TrendAnswer{}}},

		{Method: get, Pattern: "/api/v1/machines", Access: viewer, Handler: s.answer(s.apiMachines),
			Doc: Doc{Summary: "List machines", Query: parameters(machineParameters, sortParameters("name, last_scan, created, findings or access"), pageParameters), Answer: machines{}}},
		{Method: post, Pattern: "/api/v1/machines", Access: operator, Handler: s.answer(s.apiCreateMachine),
			Doc: Doc{Summary: "Add a machine. Its host key has to be approved by a person in the console before the first scan", Body: core.NewMachine{}, Answer: core.Machine{}, Status: 201}},
		{Method: patch, Pattern: "/api/v1/machines", Access: operator, Handler: s.answer(s.apiChangeMachines), // many
			Doc: Doc{Summary: "Change many machines", Body: MachinesBody{}, Answer: Changed{}}},
		{Method: get, Pattern: "/api/v1/machines/{id}", Access: viewer, Handler: s.answer(s.apiMachine), Doc: Doc{Summary: "One machine", Answer: core.Machine{}}},
		{Method: patch, Pattern: "/api/v1/machines/{id}", Access: operator, Handler: s.answer(s.apiChangeMachine),
			Doc: Doc{Summary: "Change a machine. Its address cannot change, because another address is another machine. The account and the port of one with SSH can", Body: core.MachineChange{}, Answer: core.Machine{}}},
		{Method: remove, Pattern: "/api/v1/machines/{id}", Access: operator, Handler: s.answer(s.apiDeleteMachine),
			Doc: Doc{Summary: "Remove a machine. Its findings end with the reason \"machine removed\"", Query: []string{"reason: goes into the audit log"}, Status: 204}},
		{Method: get, Pattern: "/api/v1/machines/{id}/access", Access: viewer, Handler: s.answer(s.apiMachineAccess),
			Doc: Doc{Summary: "What the last access check could read. 404 before the first one", Answer: core.AccessResult{}}},
		{Method: get, Pattern: "/api/v1/machines/{id}/services", Access: viewer, Handler: s.answer(s.apiMachineServices),
			Doc: Doc{Summary: "What the last good scan saw listen and run, with the open findings of the packages that it comes from. measured is false when no scan has looked yet, and why says why no package is known", Answer: core.MachineServices{}}},

		{Method: get, Pattern: "/api/v1/access", Access: viewer, Handler: s.answer(s.apiAccess), Doc: Doc{Summary: "How well machines are read, by cause", Answer: core.AccessOverview{}}},
		{Method: post, Pattern: "/api/v1/access/check", Access: operator, Handler: s.answer(s.apiCheckAccess),
			Doc: Doc{Summary: "Repeat the access check of machines. It makes no finding. The answer is a scan of the kind \"access\"", Body: SelectionBody{}, Answer: core.Scan{}, Status: 201}},
		{Method: post, Pattern: "/api/v1/access/acknowledge", Access: operator, Handler: s.answer(s.apiAcknowledgeAccess),
			Doc: Doc{Summary: "Say that the lost facts of machines are meant to be unreadable", Body: SelectionBody{}, Answer: Changed{}}},

		{Method: get, Pattern: "/api/v1/credentials", Access: operator, Handler: s.answer(s.apiCredentials),
			Doc: Doc{Summary: "List SSH keys: name, public half and fingerprint. A private key can never be read", Query: pageParameters, Answer: core.List[core.Credential]{}}},

		{Method: get, Pattern: "/api/v1/scans", Access: viewer, Handler: s.answer(s.apiScans),
			Doc: Doc{Summary: "List scans, the last one first", Query: parameters(scanParameters, pageParameters), Answer: scans{}}},
		{Method: post, Pattern: "/api/v1/scans", Access: operator, Handler: s.answer(s.apiStartScan), Doc: Doc{Summary: "Start a scan", Body: ScanBody{}, Answer: core.Scan{}, Status: 201}},
		{Method: get, Pattern: "/api/v1/scans/{id}", Access: viewer, Handler: s.answer(s.apiScan), Doc: Doc{Summary: "One scan", Answer: core.Scan{}}},
		{Method: get, Pattern: "/api/v1/scans/{id}/targets", Access: viewer, Handler: s.answer(s.apiScanTargets),
			Doc: Doc{Summary: "The machines of a scan", Query: parameters(targetParameters, pageParameters), Answer: core.List[core.ScanTarget]{}}},
		{Method: get, Pattern: "/api/v1/scans/{id}/progress", Access: viewer, Live: true, Handler: s.answer(s.apiScanProgress),
			Doc: Doc{Summary: "The progress of a scan, for polling. marks has one letter for each machine in the order of the scan", Answer: core.ScanProgress{}}},
		{Method: get, Pattern: "/api/v1/scans/{id}/changes", Access: viewer, Handler: s.answer(s.apiScanChanges),
			Doc: Doc{Summary: "What a scan changed on findings", Query: parameters([]string{"kind: opened, changed, resolved, reopened, retired, not_fixed and other events. Repeat it for several"}, pageParameters), Answer: core.ScanChanges{}}},
		{Method: get, Pattern: "/api/v1/scans/{id}/report", Access: operator, Handler: s.scanReport, Doc: Doc{Summary: "The JSON report of the scanner (docs/API.md)", File: "application/json"}},
		{Method: get, Pattern: "/api/v1/test-rules", Access: viewer, Handler: s.answer(s.apiTestRules), Doc: Doc{Summary: "Where real tests run. Without a rule, tests that only ask a machine run, and those that touch the program with the flaw do not", Answer: core.TestRules{}}},
		{Method: post, Pattern: "/api/v1/test-rules", Access: operator, Handler: s.answer(s.apiSetTestRules), Doc: Doc{Summary: "Put other rules for real tests in the place of all of them. Checking less for good needs the role admin. Switching tests.touch on needs a person with the password and no API token", Body: TestRulesBody{}, Answer: core.TestRules{}}},
		{Method: get, Pattern: "/api/v1/scans/{id}/news", Access: viewer, Handler: s.answer(s.apiScanNews),
			Doc: Doc{Summary: "What a scan has changed, in the things to fix of the list of vulnerabilities, the worst first", Answer: core.ScanNews{}}},
		{Method: post, Pattern: "/api/v1/scans/{id}/targets/{n}/cancel", Access: operator, Handler: s.answer(s.apiCancelTarget),
			Doc: Doc{Summary: "End the scan of one machine. The others go on, and no finding changes because of it", Answer: core.Scan{}}},
		{Method: post, Pattern: "/api/v1/scans/{id}/cancel", Access: operator, Handler: s.answer(s.apiCancelScan), Doc: Doc{Summary: "Cancel a scan. No finding changes because of it", Answer: core.Scan{}}},

		{Method: get, Pattern: "/api/v1/fixes", Access: viewer, Handler: s.answer(s.apiFixes),
			Doc: Doc{Summary: "Findings by the update that ends them, the most urgent first. Without a state only open ones count", Query: parameters(findingParameters, pageParameters), Answer: core.List[core.FixGroup]{}}},
		{Method: get, Pattern: "/api/v1/fixes/{key}", Access: viewer, Handler: s.answer(s.apiFix), Doc: Doc{Summary: "One update", Answer: core.FixGroup{}}},

		{Method: get, Pattern: "/api/v1/vulnerabilities", Access: viewer, Handler: s.answer(s.apiVulnerabilities),
			Doc: Doc{Summary: "What has to be fixed, one row for each update or setting, in the order of the page Vulnerabilities", Query: vulnParameters, Answer: core.VulnList{}}},
		{Method: get, Pattern: "/api/v1/vulnerabilities/{key}", Access: viewer, Handler: s.answer(s.apiVulnerability),
			Doc: Doc{Summary: "One of them, with its machines, what was read on each, and its CVEs", Query: flawParameters, Answer: core.VulnDetail{}}},

		{Method: get, Pattern: "/api/v1/findings", Access: viewer, Handler: s.answer(s.apiFindings),
			Doc: Doc{Summary: "List findings", Query: parameters(findingParameters, sortParameters("urgency, priority, due, first_seen, last_seen, closed, detection or machine"), pageParameters), Answer: findings{}}},
		{Method: get, Pattern: "/api/v1/findings/counts", Access: viewer, Handler: s.answer(s.apiFindingCounts),
			Doc: Doc{Summary: "Numbers of findings that add up to the total", Query: findingParameters, Answer: CountsAnswer{}}},
		{Method: get, Pattern: "/api/v1/findings/export", Access: viewer, Handler: s.findingExport,
			Doc: Doc{Summary: "Every matching finding, one in a row, without a limit. The header Provaset-Rows has their number", Query: parameters([]string{"format: csv, xlsx or json",
				"columns: names of columns. Repeat it, or separate them by commas"}, findingParameters), File: "text/csv"}},
		{Method: patch, Pattern: "/api/v1/findings", Access: operator, Handler: s.answer(s.apiChangeFindings), // many: owner, target date, note, ticket link, work state
			Doc: Doc{Summary: "Set owner, due date, note, ticket link or work state of many findings", Body: FindingsBody{}, Answer: Changed{}}},
		{Method: post, Pattern: "/api/v1/findings/check", Access: operator, Handler: s.answer(s.apiCheckFindings), // check again
			Doc: Doc{Summary: "Check the machines of findings again", Body: SelectionBody{}, Answer: core.Scan{}, Status: 201}},
		{Method: get, Pattern: "/api/v1/findings/{id}", Access: viewer, Handler: s.answer(s.apiFinding),
			Doc: Doc{Summary: "One finding with its evidence and the chain of checks behind the verdict", Answer: core.FindingDetail{}}},
		{Method: get, Pattern: "/api/v1/findings/{id}/evidence", Access: viewer, Handler: s.findingEvidence,
			Doc: Doc{Summary: "The evidence of a finding as one text for people: what was read, the rule, its sources with their digests, the day and the content. What the role may not read is left out and named", File: "text/plain"}},
		{Method: patch, Pattern: "/api/v1/findings/{id}", Access: operator, Handler: s.answer(s.apiChangeFinding), Doc: Doc{Summary: "Set owner, due date, note, ticket link or work state", Body: WorkBody{}, Answer: core.FindingDetail{}}},
		{Method: get, Pattern: "/api/v1/findings/{id}/history", Access: viewer, Handler: s.answer(s.apiFindingHistory), Doc: Doc{Summary: "What happened to a finding", Query: pageParameters, Answer: core.List[core.FindingEvent]{}}},

		{Method: get, Pattern: "/api/v1/exceptions", Access: viewer, Handler: s.answer(s.apiExceptions),
			Doc: Doc{Summary: "List accepted risks and false alarms", Query: parameters(exceptionParameters, pageParameters), Answer: exceptions{}}},
		{Method: post, Pattern: "/api/v1/exceptions", Access: operator, Handler: s.answer(s.apiCreateException), Doc: Doc{Summary: "Accept a risk or mark a false alarm", Body: ExceptionBody{}, Answer: ExceptionsMade{}, Status: 201}},
		{Method: post, Pattern: "/api/v1/exceptions/extend", Access: operator, Handler: s.answer(s.apiExtendExceptions), Doc: Doc{Summary: "Move the end of exceptions", Body: ExtendBody{}, Answer: Changed{}}},
		{Method: post, Pattern: "/api/v1/exceptions/revoke", Access: operator, Handler: s.answer(s.apiRevokeExceptions), Doc: Doc{Summary: "End exceptions now", Body: IDsBody{}, Answer: Changed{}}},
		{Method: get, Pattern: "/api/v1/exceptions/{id}", Access: viewer, Handler: s.answer(s.apiException), Doc: Doc{Summary: "One exception", Answer: core.Exception{}}},
		{Method: get, Pattern: "/api/v1/exceptions/{id}/findings", Access: viewer, Handler: s.answer(s.apiExceptionFindings),
			Doc: Doc{Summary: "The findings that an exception covers or covered", Query: pageParameters, Answer: core.List[core.CoveredFinding]{}}},

		{Method: get, Pattern: "/api/v1/targets", Access: viewer, Handler: s.answer(s.apiTargets), Doc: Doc{Summary: "The rules for due dates. 404 before the first ones", Answer: core.TargetPolicy{}}},
		{Method: post, Pattern: "/api/v1/targets", Access: admin, Handler: s.answer(s.apiSetTargets), Doc: Doc{Summary: "Set the rules for due dates, or switch them off", Body: TargetsBody{}, Answer: TargetsSet{}}},
		{Method: post, Pattern: "/api/v1/targets/preview", Access: admin, Handler: s.answer(s.apiPreviewTargets), Doc: Doc{Summary: "What other rules would change. Nothing is stored", Body: TargetsBody{}, Answer: core.TargetPreview{}}},

		{Method: get, Pattern: "/api/v1/reports", Access: viewer, Handler: s.answer(s.apiReports), Doc: Doc{Summary: "List reports, the last one first", Query: parameters(reportParameters, pageParameters), Answer: core.List[core.Report]{}}},
		{Method: post, Pattern: "/api/v1/reports", Access: operator, Handler: s.answer(s.apiCreateReport), Doc: Doc{Summary: "Ask for a report, or for one for each owner", Body: core.ReportDefinition{}, Answer: ReportsMade{}, Status: 201}},
		{Method: get, Pattern: "/api/v1/reports/{id}", Access: viewer, Live: true, Handler: s.answer(s.apiReport), Doc: Doc{Summary: "One report. Poll it until its state is ready or failed", Answer: core.Report{}}},
		{Method: patch, Pattern: "/api/v1/reports/{id}", Access: operator, Handler: s.answer(s.apiKeepReport), Doc: Doc{Summary: "Keep a report beyond its time, or let it go", Body: ReportBody{}, Answer: core.Report{}}},
		{Method: remove, Pattern: "/api/v1/reports/{id}", Access: operator, Handler: s.answer(s.apiDeleteReport), Doc: Doc{Summary: "Delete a report", Status: 204}},
		{Method: get, Pattern: "/api/v1/reports/{id}/files/{format}", Access: viewer, Handler: s.reportFile,
			Doc: Doc{Summary: "A file of a report: html, pdf, docx, pptx, csv, xlsx, md, json or zip. One that is not there yet is made from the frozen data", File: "application/octet-stream"}},
		{Method: get, Pattern: "/api/v1/report-templates", Access: operator, Handler: s.answer(s.apiReportTemplates), Doc: Doc{Summary: "List report templates", Query: pageParameters, Answer: core.List[core.ReportTemplate]{}}},
		{Method: get, Pattern: "/api/v1/report-plans", Access: operator, Handler: s.answer(s.apiReportPlans), Doc: Doc{Summary: "List planned reports", Query: pageParameters, Answer: core.List[core.ReportPlan]{}}},
		{Method: post, Pattern: "/api/v1/report-plans/{id}/run", Access: operator, Handler: s.answer(s.apiRunPlan), Doc: Doc{Summary: "Make a planned report now", Answer: ReportsMade{}, Status: 201}},

		{Method: get, Pattern: "/api/v1/schedules", Access: operator, Handler: s.answer(s.apiSchedules), Doc: Doc{Summary: "List schedules", Query: pageParameters, Answer: core.List[core.Schedule]{}}},
		{Method: post, Pattern: "/api/v1/schedules", Access: operator, Handler: s.answer(s.apiCreateSchedule), Doc: Doc{Summary: "Add a schedule", Body: core.ScheduleInput{}, Answer: core.Schedule{}, Status: 201}},
		{Method: get, Pattern: "/api/v1/schedules/{id}", Access: operator, Handler: s.answer(s.apiSchedule), Doc: Doc{Summary: "One schedule", Answer: core.Schedule{}}},
		{Method: patch, Pattern: "/api/v1/schedules/{id}", Access: operator, Handler: s.answer(s.apiChangeSchedule),
			Doc: Doc{Summary: "Change a schedule. A field that is missing stays as it is, and cadence is replaced as a whole", Body: core.ScheduleInput{}, Answer: core.Schedule{}}},
		{Method: remove, Pattern: "/api/v1/schedules/{id}", Access: operator, Handler: s.answer(s.apiDeleteSchedule), Doc: Doc{Summary: "Delete a schedule", Status: 204}},
		{Method: post, Pattern: "/api/v1/schedules/{id}/run", Access: operator, Handler: s.answer(s.apiRunSchedule), Doc: Doc{Summary: "Run a schedule now", Answer: core.Scan{}, Status: 201}},

		{Method: get, Pattern: "/api/v1/detections", Access: viewer, Handler: s.answer(s.apiDetections), Doc: Doc{Summary: "List what the active content can check", Query: parameters(detectionParameters, pageParameters), Answer: core.List[core.DetectionRow]{}}},
		{Method: get, Pattern: "/api/v1/detections/counts", Access: viewer, Handler: s.answer(s.apiDetectionCounts), Doc: Doc{Summary: "Numbers of detections", Query: detectionParameters, Answer: core.DetectionCounts{}}},
		{Method: get, Pattern: "/api/v1/detections/words", Access: viewer, Handler: s.answer(s.apiDetectionWords), Doc: Doc{Summary: "The words that detections can be filtered by", Answer: core.DetectionWords{}}},
		{Method: get, Pattern: "/api/v1/detections/coverage", Access: viewer, Handler: s.answer(s.apiDetectionCoverage), Doc: Doc{Summary: "What the content covers, by system and product, and the systems without version data", Answer: core.Coverage{}}},
		{Method: get, Pattern: "/api/v1/detections/{id}", Access: viewer, Handler: s.answer(s.apiDetection), Doc: Doc{Summary: "One detection with its conditions, sources and tests", Answer: core.DetectionDetail{}}},
		{Method: get, Pattern: "/api/v1/detections/{id}/last-scan", Access: viewer, Handler: s.answer(s.apiDetectionLast),
			Doc: Doc{Summary: "What the last scan of each machine did with a detection: the machines with another answer than before, where it failed, and how long it took. A machine that was not checked is not in it", Answer: core.DetectionRuns{}}},

		{Method: get, Pattern: "/api/v1/content", Access: viewer, Handler: s.answer(s.apiContent), Doc: Doc{Summary: "The state of the detection content", Answer: core.ContentStatus{}}},
		{Method: get, Pattern: "/api/v1/content/versions", Access: viewer, Handler: s.answer(s.apiContentVersions), Doc: Doc{Summary: "The versions that were in use, the last one first", Query: pageParameters, Answer: core.List[core.ContentVersion]{}}},
		{Method: post, Pattern: "/api/v1/content/pull", Access: operator, Handler: s.answer(s.apiPullContent), Doc: Doc{Summary: "Fetch and verify the content now. An error leaves the active content in use", Answer: core.ContentStatus{}}},
	}, append(s.discoveryAPI(), s.inUseAPI()...)...)
}
