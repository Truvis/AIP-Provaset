package web

import (
	"strings"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// Descriptions of the parameters of the lists in this file.
var (
	logParameters = []string{
		"kind: " + strings.Join(strs(core.LogKinds()), ", ") + ". Repeat it for several. discovery is for operator",
		"result: " + strings.Join(strs(core.LogResults()), ", ") + ". Repeat it for several",
		"cause: " + strings.Join(core.LogCauses(), ", ") + ". Repeat it for several",
		"level: " + strings.Join(strs(core.LogLevels()), ", ") + ". Repeat it for several",
		"machine: the id of a machine",
		"scan: the id of a scan",
		"owner: an owner of machines. An empty value means machines without one",
		"tag: a tag of machines",
		"detection: the id of a detection that failed or has no clear answer in the run",
		"same: the same problem as a line of a log, as /log/elsewhere gives it",
		"slower: runs that took longer than so many seconds",
		"days: runs of the last so many days",
		"on: the runs of one day",
		"problems: true for runs with something to look at",
		"last: true for the last run of each machine",
		"q: a part of the name. For operator also a part of a command, a path, a package or a detection in the lines",
	}
	lineParameters = []string{
		"lines: all for every line. Without it the steps come, and what went wrong with what stands behind it",
		"detection: the lines about one detection, and those of the facts that it wanted",
		"part: the name of a fact, or its beginning such as kv",
		"stage: " + strings.Join(model.TraceStages(), ", "),
		"q: a part of a line, of what the role may see",
		"after: the number of the last line that the caller has",
		"limit: 1 to 200 lines. The usual number is 200",
	}
	bundleParameters = []string{"cve: a CVE to explain in it. Repeat it for several, at most 20", "facts: true to put the facts in", "real_names: true to leave the names as they are, for admin"}
	whyParameters    = []string{
		"answer: " + strings.Join(strs(model.WhyAnswers()), ", "),
		"mark: " + strings.Join(strs(model.WhyMarks()), ", "),
		"owner: an owner of machines. An empty value means machines without one",
		"tag: a tag of machines",
		"q: a part of the name of a machine",
	}
)

// logRoutes show what a scan did on a machine and why a machine does not have a CVE
// (docs/CONSOLE_NEXT.md N8). The role in the table opens a route. What a line shows
// to the role is decided by the service.
func (s *Server) logRoutes() []Route {
	const one = "/api/v1/scans/{id}/targets/{n}"
	return []Route{
		{Method: get, Pattern: "/api/v1/logs", Access: viewer, Handler: s.answer(s.apiLogs),
			Doc: Doc{Summary: "List the logs of scans, access checks, searches and content updates, the last one first, with the numbers for the filters", Query: parameters(logParameters, pageParameters), Answer: core.LogPage{}}},
		{Method: get, Pattern: "/api/v1/logs/groups", Access: viewer, Handler: s.answer(s.apiLogGroups),
			Doc: Doc{Summary: "The same in groups, the ones with the most to look at first", Query: parameters([]string{"group: " + strings.Join(strs(core.LogGroupBys()), ", ")}, logParameters), Answer: core.LogGroups{}}},
		{Method: get, Pattern: "/api/v1/logs/settings", Access: operator, Handler: s.answer(s.apiLogSettings),
			Doc: Doc{Summary: "The usual level, the machines that write everything down, and how long logs are kept", Answer: core.LogSettings{}}},
		{Method: post, Pattern: "/api/v1/logs/settings", Access: admin, Handler: s.answer(s.apiSetLogLevel),
			Doc: Doc{Summary: "Set the usual level: normal or steps", Body: LogLevelBody{}, Answer: core.LogSettings{}}},
		{Method: get, Pattern: "/api/v1/logs/{id}", Access: viewer, Handler: s.answer(s.apiLog),
			Doc: Doc{Summary: "One log by its own id, also that of a search or of a content update", Query: lineParameters, Answer: core.MachineLog{}}},
		{Method: get, Pattern: one + "/log", Access: viewer, Live: true, Handler: s.answer(s.apiTargetLog),
			Doc: Doc{Summary: "The log of one machine in a scan. While it runs, ask again with after and the last number. Asking does not keep a session alive. Commands and paths are for operator, rows and conditions for reviewer too", Query: lineParameters, Answer: core.MachineLog{}}},
		{Method: get, Pattern: one + "/log/elsewhere", Access: viewer, Handler: s.answer(s.apiLogElsewhere),
			Doc: Doc{Summary: "The machines whose last run has the same problem", Query: []string{"line: the number of a line with a problem"}, Answer: core.LogElsewhere{}}},
		{Method: get, Pattern: one + "/log/compare", Access: viewer, Handler: s.answer(s.apiLogCompare),
			Doc: Doc{Summary: "What is different from the last good run before it", Answer: core.LogComparison{}}},
		{Method: get, Pattern: one + "/log/file", Access: operator, Handler: s.logFile,
			Doc: Doc{Summary: "The whole log, one JSON object in each line. The audit log keeps who took it", File: "application/x-ndjson"}},
		{Method: get, Pattern: one + "/facts", Access: operator, Handler: s.answer(s.apiFacts),
			Doc: Doc{Summary: "What was read on the machine, one group at a time", Query: parameters([]string{"group: one of groups in the answer. Without it the first one"}, pageParameters), Answer: core.RunFacts{}}},
		{Method: get, Pattern: one + "/facts/file", Access: admin, Handler: s.factsFile,
			Doc: Doc{Summary: "The whole facts document as provaset facts writes it, without the name of the machine. The audit log keeps who took it", File: "application/json"}},
		{Method: get, Pattern: one + "/bundle", Access: operator, Handler: s.answer(s.apiBundle),
			Doc: Doc{Summary: "What a support bundle would hold, with the whole text of each file and the table of the names. Nothing leaves the console", Query: bundleParameters, Answer: core.SupportBundle{}}},
		{Method: post, Pattern: one + "/bundle", Access: operator, Handler: s.apiBundleFile,
			Doc: Doc{Summary: "The support bundle as a ZIP file. The audit log keeps who took it and its SHA-256", Body: BundleBody{}, File: "application/zip"}},
		{Method: get, Pattern: "/api/v1/machines/{id}/why", Access: viewer, Handler: s.answer(s.apiWhy),
			Doc: Doc{Summary: "Why a machine does not have a CVE, or that it has it. Five of the ten answers say that nobody knows", Query: []string{"cve: a CVE, or the id of a detection"}, Answer: core.MachineWhy{}}},
		{Method: post, Pattern: "/api/v1/machines/{id}/log-level", Access: operator, Handler: s.answer(s.apiEverything),
			Doc: Doc{Summary: "Write everything down in the next scans of a machine, for at most 24 hours. 0 ends it", Body: EverythingBody{}, Answer: core.LogWatch{}}},
		{Method: get, Pattern: "/api/v1/why", Access: viewer, Handler: s.answer(s.apiWhyAll),
			Doc: Doc{Summary: "The same for every enabled machine, those that have it first and then those of which nobody knows", Query: parameters([]string{"cve: a CVE, or the id of a detection"}, whyParameters, pageParameters), Answer: core.WhyOverview{}}},
		{Method: get, Pattern: "/api/v1/detections/{id}/runs", Access: viewer, Handler: s.answer(s.apiDetectionRuns),
			Doc: Doc{Summary: "What a detection said about every enabled machine, and what it could not read", Query: parameters(whyParameters, pageParameters), Answer: core.WhyOverview{}}},
		{Method: get, Pattern: "/api/v1/console-log", Access: admin, Live: true, Handler: s.answer(s.apiConsoleLog),
			Doc: Doc{Summary: "The last 2,000 lines of the console itself since it was started", Query: []string{"after: the number of the last line that the caller has"}, Answer: core.ConsoleLog{}}},

		// Files for the pages.
		{Method: get, Pattern: "/scans/{id}/machines/{n}/log/file", Access: operator, Handler: s.logFile},
		{Method: get, Pattern: "/scans/{id}/machines/{n}/facts/file", Access: admin, Handler: s.factsFile},
		{Method: post, Pattern: "/scans/{id}/machines/{n}/bundle/file", Access: operator, Handler: s.bundleFile},
	}
}
