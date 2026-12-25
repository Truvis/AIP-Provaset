package core

import "provaset/internal/model"

// The names of verdicts and states are fixed (CONSOLE.md section 9). Pages,
// reports and mails take them from here, so that a verdict is called the same
// everywhere.

// VerdictLabel is the name of a verdict for people.
func VerdictLabel(v model.Verdict) string {
	switch v {
	case model.VerdictExposed:
		return "Exposed"
	case ExposedByVersion:
		return "Exposed by version"
	case model.VerdictPotential:
		return "Potential (banner only)"
	case model.VerdictAffectedExposureUnknown:
		return "Affected, exposure unknown"
	case model.VerdictAffectedNotExposed:
		return "Affected, not exposed"
	case model.VerdictVersionUnknown:
		return "Version unknown"
	case model.VerdictNotAffected:
		return "Not affected"
	case model.VerdictNotApplicable:
		return "Not installed"
	}
	return "Unknown verdict"
}

// StatusLabel is the name of a finding state for people.
func StatusLabel(s FindingState) string {
	switch s {
	case FindingOpen:
		return "Open"
	case FindingAccepted:
		return "Risk accepted"
	case FindingFalseAlarm:
		return "False alarm"
	case FindingResolved:
		return "Resolved"
	case FindingRetired:
		return "Retired, no longer checked"
	case FindingRemoved:
		return "Machine deleted"
	}
	return "Unknown state"
}

// ResolutionLabel says for people why a finding is resolved.
func ResolutionLabel(r Resolution) string {
	switch r {
	case ResolvedFixedVersion:
		return "A fixed version is installed"
	case ResolvedPackageGone:
		return "The package is no longer installed"
	case ResolvedBelowIntroduced:
		return "The installed version is older than the flaw"
	case ResolvedNotAffected:
		return "The vendor lists this platform as not affected"
	case ResolvedBanner:
		return "The server no longer announces an affected version. This does not prove a fix"
	case ResolvedRelease:
		return "The machine runs a release that gets security fixes"
	}
	return "The detection no longer applies"
}

// VersionStateLabel says for people how far the version data covers a machine.
func VersionStateLabel(s VersionState) string {
	switch s {
	case VersionFull:
		return "Every package was compared"
	case VersionPartial:
		return "Some packages could not be compared"
	case VersionNone:
		return "No version data for this system"
	}
	return "Not compared"
}

// CauseLabel says for people why something changed.
func CauseLabel(c Cause) string {
	switch c {
	case CauseMachine:
		return "The machine changed"
	case CauseContent:
		return "The detection content changed"
	case CauseAccess:
		return "The access to the machine changed"
	case CausePerson:
		return "Somebody decided it"
	case CauseMode:
		return "The scan ran in another mode"
	}
	return "Unknown cause"
}

// WorkLabel is the name of a work state for people.
func WorkLabel(w WorkState) string {
	switch w {
	case WorkNone, "":
		return "Not started"
	case WorkInProgress:
		return "In progress"
	case WorkReportedFixed:
		return "Reported fixed, waits for a check"
	}
	return "Unknown work state"
}

// FixKindLabel is the heading of a group of fixes.
func FixKindLabel(k FixKind) string {
	switch k {
	case FixUpdate:
		return "Install an update"
	case FixSetting:
		return "Change a setting"
	case FixSubscription:
		return "The fix needs a subscription"
	case FixRelease:
		return "Move to a supported release"
	case FixNone:
		return "No fix available"
	case FixUnknown:
		return "Package or version not known"
	}
	return "Unknown kind of fix"
}

// ExceptionKindLabel is the name of a kind of exception for people.
func ExceptionKindLabel(k ExceptionKind) string {
	switch k {
	case ExceptionAcceptedRisk:
		return "Accepted risk"
	case ExceptionFalseAlarm:
		return "False alarm"
	}
	return "Unknown kind of exception"
}

// EndReasonLabel says for people why an exception ended.
func EndReasonLabel(r EndReason) string {
	switch r {
	case EndExpired:
		return "It ran out"
	case EndRevoked:
		return "Somebody ended it"
	case EndWorse:
		return "The finding got worse"
	case EndClosed:
		return "The finding was closed"
	case EndDetectionChanged:
		return "The detection changed"
	case EndOutOfScope:
		return "The machine lost the tag"
	case EndMachineRemoved:
		return "The machine was deleted"
	}
	return "Unknown reason"
}

// SpanEndLabel says for people how an episode ended.
func SpanEndLabel(e SpanEnd) string {
	switch e {
	case "":
		return "Still open"
	case SpanChanged:
		return "Changed and still open"
	case SpanRetired:
		return "The detection is no longer in the content. This is not a fix"
	case SpanMachineRemoved:
		return "The machine was deleted. This is not a fix"
	}
	return ResolutionLabel(Resolution(e))
}

// AccessLabel is the name of an access level for people.
func AccessLabel(l AccessLevel) string {
	switch l {
	case AccessFull:
		return "Everything could be read"
	case AccessReduced:
		return "Some facts could not be read"
	case AccessNone:
		return "Could not be read"
	case AccessUnknown:
		return "Never read"
	}
	return "Unknown access"
}

// ErrorKindLabel says for people why a machine could not be read.
func ErrorKindLabel(k ErrorKind) string {
	switch k {
	case ErrorUnreachable:
		return "No connection"
	case ErrorHostKey:
		return "The host key is not approved"
	case ErrorLogin:
		return "The login was refused"
	case ErrorTimeout:
		return "Not finished in time"
	case ErrorPlatform:
		return "This system cannot be read"
	case ErrorNoFacts:
		return "Logged in and learned nothing"
	case ErrorOther:
		return "Another problem"
	}
	return "Unknown problem"
}

// ScanPhaseLabel says for people what is being done on a machine.
func ScanPhaseLabel(p ScanPhase) string {
	switch p {
	case PhaseConnect:
		return "Connecting"
	case PhaseRead:
		return "Reading packages and settings"
	case PhaseCheck:
		return "Checking against the content"
	case PhaseStore:
		return "Storing the result"
	}
	return "Waiting"
}

// ScanStateLabel is the name of a state of a scan for people.
func ScanStateLabel(s ScanState) string {
	switch s {
	case ScanQueued:
		return "Waiting"
	case ScanRunning:
		return "Running"
	case ScanCompleted:
		return "Completed"
	case ScanCompletedWithErrors:
		return "Completed, not every machine was checked"
	case ScanFailed:
		return "Failed"
	case ScanCancelled:
		return "Cancelled"
	case ScanInterrupted:
		return "Interrupted"
	}
	return "Unknown state"
}

// TargetStateLabel is the name of a state of one machine in a scan.
func TargetStateLabel(s TargetState) string {
	switch s {
	case TargetQueued:
		return "Waiting"
	case TargetRunning:
		return "Running"
	case TargetCompleted:
		return "Checked"
	case TargetFailed:
		return "Not checked"
	case TargetCancelled:
		return "Cancelled"
	case TargetInterrupted:
		return "Interrupted"
	case TargetSkipped:
		return "Left over"
	}
	return "Unknown state"
}
