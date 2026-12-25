package web

// apiRoutes are the JSON API of CONSOLE.md section 12. docs/openapi.yaml
// describes them, and a test compares both.
//
// A change of many objects takes {"ids": [...]} with up to
// core.MaxSelection ids, or {"filter": "..."} with the query of a list.
func (s *Server) apiRoutes() []Route {
	return []Route{
		{Method: get, Pattern: "/api/v1/search", Access: viewer, Handler: s.apiSearch},
		{Method: get, Pattern: "/api/v1/trend", Access: viewer, Handler: s.apiTrend},

		{Method: get, Pattern: "/api/v1/machines", Access: viewer},
		{Method: post, Pattern: "/api/v1/machines", Access: operator},
		{Method: patch, Pattern: "/api/v1/machines", Access: operator}, // many
		{Method: get, Pattern: "/api/v1/machines/{id}", Access: viewer},
		{Method: patch, Pattern: "/api/v1/machines/{id}", Access: operator},
		{Method: remove, Pattern: "/api/v1/machines/{id}", Access: operator},

		{Method: get, Pattern: "/api/v1/access", Access: viewer},
		{Method: post, Pattern: "/api/v1/access/check", Access: operator},
		{Method: post, Pattern: "/api/v1/access/acknowledge", Access: operator},

		{Method: get, Pattern: "/api/v1/credentials", Access: operator},

		{Method: get, Pattern: "/api/v1/scans", Access: viewer},
		{Method: post, Pattern: "/api/v1/scans", Access: operator},
		{Method: get, Pattern: "/api/v1/scans/{id}", Access: viewer},
		{Method: get, Pattern: "/api/v1/scans/{id}/targets", Access: viewer},
		{Method: get, Pattern: "/api/v1/scans/{id}/progress", Access: viewer, Live: true},
		{Method: get, Pattern: "/api/v1/scans/{id}/report", Access: viewer},
		{Method: post, Pattern: "/api/v1/scans/{id}/cancel", Access: operator},

		{Method: get, Pattern: "/api/v1/fixes", Access: viewer, Handler: s.apiFixes},
		{Method: get, Pattern: "/api/v1/fixes/{key}", Access: viewer, Handler: s.apiFix},

		{Method: get, Pattern: "/api/v1/findings", Access: viewer, Handler: s.apiFindings},
		{Method: get, Pattern: "/api/v1/findings/counts", Access: viewer, Handler: s.apiFindingCounts},
		{Method: get, Pattern: "/api/v1/findings/export", Access: viewer, Handler: s.findingExport},
		{Method: patch, Pattern: "/api/v1/findings", Access: operator, Handler: s.apiFindingsChange},     // many: owner, target date, note, ticket link, work state
		{Method: post, Pattern: "/api/v1/findings/check", Access: operator, Handler: s.apiFindingsCheck}, // check again
		{Method: get, Pattern: "/api/v1/findings/{id}", Access: viewer, Handler: s.apiFinding},
		{Method: patch, Pattern: "/api/v1/findings/{id}", Access: operator, Handler: s.apiFindingChange},
		{Method: get, Pattern: "/api/v1/findings/{id}/history", Access: viewer, Handler: s.apiFindingHistory},

		{Method: get, Pattern: "/api/v1/exceptions", Access: viewer, Handler: s.apiExceptions},
		{Method: post, Pattern: "/api/v1/exceptions", Access: operator, Handler: s.apiExceptionCreate},
		{Method: post, Pattern: "/api/v1/exceptions/extend", Access: operator, Handler: s.apiExceptionExtend},
		{Method: post, Pattern: "/api/v1/exceptions/revoke", Access: operator, Handler: s.apiExceptionRevoke},
		{Method: get, Pattern: "/api/v1/exceptions/{id}", Access: viewer, Handler: s.apiException},
		{Method: get, Pattern: "/api/v1/exceptions/{id}/findings", Access: viewer, Handler: s.apiExceptionFindings},

		{Method: get, Pattern: "/api/v1/targets", Access: viewer, Handler: s.apiTargets},
		{Method: post, Pattern: "/api/v1/targets", Access: admin, Handler: s.apiTargetsSet},

		{Method: get, Pattern: "/api/v1/reports", Access: viewer, Handler: s.apiReports},
		{Method: post, Pattern: "/api/v1/reports", Access: operator, Handler: s.apiReportCreate},
		{Method: get, Pattern: "/api/v1/reports/{id}", Access: viewer, Handler: s.apiReport},
		{Method: patch, Pattern: "/api/v1/reports/{id}", Access: operator, Handler: s.apiReportKeep}, // keep
		{Method: remove, Pattern: "/api/v1/reports/{id}", Access: operator, Handler: s.apiReportDelete},
		{Method: get, Pattern: "/api/v1/reports/{id}/files/{format}", Access: viewer, Handler: s.reportFile},
		{Method: get, Pattern: "/api/v1/report-templates", Access: operator, Handler: s.apiReportTemplates},
		{Method: get, Pattern: "/api/v1/report-plans", Access: operator, Handler: s.apiReportPlans},
		{Method: post, Pattern: "/api/v1/report-plans/{id}/run", Access: operator, Handler: s.apiReportPlanRun},

		{Method: get, Pattern: "/api/v1/schedules", Access: operator},
		{Method: post, Pattern: "/api/v1/schedules", Access: operator},
		{Method: get, Pattern: "/api/v1/schedules/{id}", Access: operator},
		{Method: patch, Pattern: "/api/v1/schedules/{id}", Access: operator},
		{Method: remove, Pattern: "/api/v1/schedules/{id}", Access: operator},

		{Method: get, Pattern: "/api/v1/detections", Access: viewer, Handler: s.apiDetections},
		{Method: get, Pattern: "/api/v1/detections/{id}", Access: viewer, Handler: s.apiDetection},

		{Method: get, Pattern: "/api/v1/content", Access: viewer, Handler: s.apiContent},
		{Method: post, Pattern: "/api/v1/content/pull", Access: operator, Handler: s.apiContentPull},
	}
}
