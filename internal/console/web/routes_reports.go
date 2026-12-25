package web

// LogoMaxBody is the limit for the form of a brand: a logo of 1 MiB and the
// lines of text.
const LogoMaxBody = 1<<20 + 64<<10

// reportRoutes make and hand out reports. Every user may read a finished
// report. Service: Reports. What an admin decides about reports is on
// /settings/reports.
func (s *Server) reportRoutes() []Route {
	return []Route{
		{Method: get, Pattern: "/reports", Access: viewer, Handler: s.reports, Page: "reports"},
		{Method: post, Pattern: "/reports/change", Access: operator, Handler: s.changeReports, Form: ReportsForm{}}, // several at once
		{Method: get, Pattern: "/reports/new", Access: operator, Handler: s.reportNew, Page: "report-new"},
		{Method: post, Pattern: "/reports", Access: operator, Handler: s.createReport, Page: "report-new", Form: ReportDefinitionForm{}},
		{Method: get, Pattern: "/reports/{id}", Access: viewer, Handler: s.report, Page: "report"},
		{Method: get, Pattern: "/reports/{id}/files/{format}", Access: viewer, Handler: s.reportFile},
		// Keep or delete, by the field "action". An address below /reports/{id}
		// would be ambiguous with /reports/plans/{id}.
		{Method: post, Pattern: "/reports/{id}", Access: operator, Handler: s.changeReport, Form: ReportForm{}},

		// A custom report: put together, looked at, made or saved. The basket
		// is what a user has picked for one in the lists.
		{Method: get, Pattern: "/reports/builder", Access: operator, Handler: s.reportBuilder, Page: "report-builder"},
		{Method: post, Pattern: "/reports/builder", Access: operator, MaxBody: BuilderMaxBody, Handler: s.buildReport, Page: "report-builder", Form: ReportBuilderForm{}},
		{Method: get, Pattern: "/reports/basket", Access: operator, Handler: s.reportBasket, Page: "report-basket"},
		{Method: post, Pattern: "/reports/basket", Access: operator, Handler: s.changeBasket, Form: ReportBasketForm{}},
		{Method: get, Pattern: "/reports/logos/{id}", Access: operator, Handler: s.reportLogo},
		{Method: post, Pattern: "/reports/templates/{id}/copy", Access: operator, Handler: s.copyTemplate, Form: CopyForm{}},

		// Saved definitions.
		{Method: get, Pattern: "/reports/templates", Access: operator, Handler: s.reportTemplates, Page: "report-templates"},
		{Method: post, Pattern: "/reports/templates", Access: operator, Handler: s.saveTemplate, Page: "report-template", Form: TemplateForm{}},
		{Method: get, Pattern: "/reports/templates/new", Access: operator, Handler: s.reportTemplateNew, Page: "report-template"},
		{Method: get, Pattern: "/reports/templates/{id}", Access: operator, Handler: s.reportTemplate, Page: "report-template"},
		{Method: post, Pattern: "/reports/templates/{id}", Access: operator, Handler: s.saveTemplate, Page: "report-template", Form: TemplateForm{}},
		{Method: post, Pattern: "/reports/templates/{id}/delete", Access: operator, Handler: s.deleteOne(s.deleteTemplate, "/reports/templates", "template_deleted"), Form: struct{}{}},

		// How a report looks.
		{Method: get, Pattern: "/reports/brands", Access: operator, Handler: s.brands, Page: "report-brands"},
		{Method: post, Pattern: "/reports/brands", Access: operator, MaxBody: LogoMaxBody, Handler: s.saveBrand, Page: "report-brand", Form: BrandForm{}},
		{Method: get, Pattern: "/reports/brands/new", Access: operator, Handler: s.brandNew, Page: "report-brand"},
		{Method: get, Pattern: "/reports/brands/{id}", Access: operator, Handler: s.brand, Page: "report-brand"},
		{Method: get, Pattern: "/reports/brands/logo/{id}", Access: operator, Handler: s.brandLogo},
		{Method: post, Pattern: "/reports/brands/{id}", Access: operator, MaxBody: LogoMaxBody, Handler: s.saveBrand, Page: "report-brand", Form: BrandForm{}},
		{Method: post, Pattern: "/reports/brands/{id}/delete", Access: operator, Handler: s.deleteOne(s.deleteBrand, "/reports/brands", "brand_deleted"), Form: struct{}{}},

		// Reports at a time, after a schedule, or by hand from a saved
		// definition.
		{Method: get, Pattern: "/reports/plans", Access: operator, Handler: s.reportPlans, Page: "report-plans"},
		{Method: post, Pattern: "/reports/plans", Access: operator, Handler: s.savePlan, Page: "report-plan", Form: PlanForm{}},
		{Method: get, Pattern: "/reports/plans/new", Access: operator, Handler: s.planNew, Page: "report-plan"},
		{Method: get, Pattern: "/reports/plans/{id}", Access: operator, Handler: s.plan, Page: "report-plan"},
		{Method: post, Pattern: "/reports/plans/{id}", Access: operator, Handler: s.savePlan, Page: "report-plan", Form: PlanForm{}},
		{Method: post, Pattern: "/reports/plans/{id}/run", Access: operator, Handler: s.runPlan, Form: struct{}{}},
		{Method: post, Pattern: "/reports/plans/{id}/delete", Access: operator, Handler: s.deleteOne(s.deletePlan, "/reports/plans", "plan_deleted"), Form: struct{}{}},
	}
}
