package core

import "strings"

// AuditArea is a group of actions that a person looks for together.
type AuditArea string

const (
	AuditSignIn      AuditArea = "sign_in"
	AuditMachines    AuditArea = "machines"
	AuditCredentials AuditArea = "keys"
	AuditScans       AuditArea = "scans"
	AuditFindings    AuditArea = "findings"
	AuditReports     AuditArea = "reports"
	AuditSettings    AuditArea = "settings"
)

// auditAreas has the first part of every action name of an area.
var auditAreas = []struct {
	area  AuditArea
	label string
	parts []string
}{
	{AuditSignIn, "Signing in", []string{"auth"}},
	{AuditMachines, "Machines and host keys", []string{"machine", "host_key", "discovery"}},
	{AuditCredentials, "SSH keys", []string{"credential"}},
	{AuditScans, "Scans", []string{"scan", "schedule"}},
	{AuditFindings, "Findings and exceptions", []string{"finding", "exception", "filter", "review"}},
	{AuditReports, "Reports", []string{"report", "report_template", "report_plan", "brand"}},
	{AuditSettings, "Settings", []string{"user", "token", "content", "target_policy", "destination", "setting", "audit", "console", "request"}},
}

// AuditAreas returns every area in the order a page lists them.
func AuditAreas() []AuditArea {
	out := make([]AuditArea, len(auditAreas))
	for i, a := range auditAreas {
		out[i] = a.area
	}
	return out
}

// Label is the name of the area for people.
func (a AuditArea) Label() string {
	for _, x := range auditAreas {
		if x.area == a {
			return x.label
		}
	}
	return "Other"
}

// Prefixes returns what the action names of the area start with, each with
// its dot. It is empty for an area that does not exist.
func (a AuditArea) Prefixes() []string {
	for _, x := range auditAreas {
		if x.area == a {
			out := make([]string, len(x.parts))
			for i, p := range x.parts {
				out[i] = p + "."
			}
			return out
		}
	}
	return nil
}

// actionLabels says for people what was done. TestEveryActionHasAName finds
// the actions of the whole console that are missing here.
var actionLabels = map[Action]string{
	ActionDenied:    "Asked for something without the role",
	ActionRotateKey: "Changed the master key",
	ActionRestore:   "Started with a restored backup",

	ActionSetup:             "Set up the console",
	ActionSetupFailed:       "Tried to set up the console",
	ActionLogin:             "Signed in",
	ActionLoginFailed:       "Tried to sign in",
	ActionLogout:            "Signed out",
	ActionEndSessions:       "Ended sessions of their own",
	ActionProofFailed:       "Gave a wrong password for a protected step",
	ActionPasswordChange:    "Changed the password",
	ActionTOTPOn:            "Switched one-time codes on",
	ActionTOTPOff:           "Switched one-time codes off",
	ActionRecoveryCodes:     "Made new recovery codes",
	ActionTokenRefused:      "Used a token that is no longer valid",
	ActionUserCreate:        "Added a user",
	ActionUserUpdate:        "Changed a user",
	ActionUserDelete:        "Deleted a user",
	ActionUserResetPassword: "Made a one-time password",
	ActionUserResetTOTP:     "Switched off the one-time codes of a user",
	ActionUserEndSessions:   "Ended sessions of a user",
	ActionTokenCreate:       "Made a token",
	ActionTokenRevoke:       "Revoked a token",

	ActionAuditExport:          "Exported the audit log",
	ActionCredentialGenerate:   "Made an SSH key",
	ActionCredentialImport:     "Imported an SSH key",
	ActionCredentialDelete:     "Deleted an SSH key",
	ActionHostKeyFetch:         "Fetched a host key",
	ActionHostKeyApprove:       "Approved a host key",
	ActionHostKeyApproveChange: "Approved a changed host key",
	ActionHostKeyCompare:       "Compared a host key",
	ActionHostKeyReject:        "Refused a host key",
	ActionHostKeyChanged:       "Saw another host key",
	ActionMachineCreate:        "Added a machine",
	ActionMachineImport:        "Imported machines",
	ActionMachineUpdate:        "Changed a machine",
	ActionMachineDelete:        "Removed a machine",
	ActionMachineExport:        "Exported machines",
	ActionContentsExport:       "exported what runs and what is installed on a machine",
	ActionMachineCheck:         "Checked the access",
	ActionMachineAcknowledge:   "Accepted that values are not read",

	ActionScanStart:            "Started a scan",
	ActionScanCancel:           "Cancelled a scan",
	ActionScanStopAll:          "Stopped everything",
	ActionScanGoOn:             "Lifted the stop of everything",
	ActionScanExport:           "Exported scans",
	ActionScheduleCreate:       "Added a schedule",
	ActionScheduleUpdate:       "Changed a schedule",
	ActionScheduleDelete:       "Deleted a schedule",
	ActionScheduleSkip:         "Left a run of a schedule out",
	ActionScheduleClock:        "Planned a schedule again after a wrong clock",
	ActionFindingChange:        "Changed work on findings",
	ActionFindingExport:        "Exported findings",
	ActionFindingExportUpdates: "Exported a list of updates",
	ActionExceptionCreate:      "Made an exception",
	ActionExceptionExport:      "Exported exceptions",
	ActionExceptionExtend:      "Extended an exception",
	ActionExceptionRevoke:      "Ended an exception",
	ActionFilterSave:           "Saved a filter",
	ActionFilterDelete:         "Deleted a filter",
	ActionTargetPolicy:         "Set the due dates",
	ActionContentPull:          "Pulled detection content",
	ActionContentExport:        "Exported detections",
	ActionPurge:                "Deleted what is past its retention time",
	ActionReviewApprove:        "Approved a detection",
	ActionReviewReject:         "Rejected a detection",
	ActionReviewEvaluate:       "Tried a detection on a machine",

	// Written by internal/console/report.
	"report.create":          "Asked for a report",
	"report.release":         "Stopped keeping a report",
	"report.fail":            "Could not make a report",
	"report.download":        "Downloaded a report",
	"report.keep":            "Marked a report to be kept",
	"report.delete":          "Deleted a report",
	"report.expire":          "Deleted old reports",
	"report.template_save":   "Saved a report template",
	"report.template_delete": "Deleted a report template",
	"report.brand_save":      "Saved a brand",
	"report.brand_delete":    "Deleted a brand",
	"report.plan_save":       "Saved a report plan",
	"report.plan_run":        "Ran a report plan",
	"report.plan_delete":     "Deleted a report plan",
	"report.settings_save":   "Changed the settings of reports",

	// Written by internal/console/notify and internal/console/discover.
	"destination.save":   "Saved a destination for messages",
	"destination.delete": "Deleted a destination for messages",
	"destination.test":   "Sent a test message",
	"destination.resend": "Sent a message again",
	"discovery.start":    "Searched a network",
	"discovery.cancel":   "Stopped the search of a network",
	"discovery.end":      "Finished the search of a network",
}

// ActionLabel says for people what was done.
func ActionLabel(a Action) string {
	if l, ok := actionLabels[a]; ok {
		return l
	}
	return strings.ReplaceAll(strings.ReplaceAll(string(a), ".", ": "), "_", " ")
}

// OutcomeLabel is the name of an outcome for people.
func OutcomeLabel(o Outcome) string {
	switch o {
	case OutcomeOK:
		return "Done"
	case OutcomeDenied:
		return "Refused"
	case OutcomeFailed:
		return "Failed"
	}
	return "Unknown"
}
