package core

// StartView is one of the five start pages (CONSOLE_NEXT.md N3).
type StartView string

const (
	StartManagement StartView = "management"
	StartProgramme  StartView = "programme"
	StartSecurity   StartView = "security"
	StartWork       StartView = "work"
	StartAudit      StartView = "audit"
)

// StartViews returns every view in the order of the tabs.
func StartViews() []StartView {
	return []StartView{StartManagement, StartProgramme, StartSecurity, StartWork, StartAudit}
}
