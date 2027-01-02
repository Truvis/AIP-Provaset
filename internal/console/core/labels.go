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
	case ResolvedRuledOut:
		return "Ruled out, the machine is as it was"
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
	case VersionUnread:
		return "The packages could not be read"
	case VersionUndecided:
		return "The server shows no version"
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
	case FixBuild:
		return "The installed build cannot be compared"
	case FixRestart:
		return "Restart what runs since before the update"
	case FixStop:
		return "Stop what still runs without its package"
	case FixUnread:
		return "What is installed could not be read"
	case FixDisputed:
		return "Two sources disagree about the fixed version"
	case FixNewer:
		return "The installed version is newer than the vendor data"
	case FixLivePatch:
		return "Look whether the live patch is loaded"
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
		return "The date was reached"
	case EndRevoked:
		return "Ended by a person"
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
	case EndConfirmed:
		return "The flaw was confirmed"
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

// GoneLabel says for people why a finding left the open list without a fix.
func GoneLabel(e SpanEnd) string {
	switch e {
	case SpanMachineRemoved:
		return "The machine was taken off the list"
	case SpanRetired:
		return "The detection is no longer in the content"
	case SpanEnd(ResolvedPackageGone):
		return "The package is gone from the machine"
	}
	return ResolutionLabel(Resolution(e))
}

// WhyUnfixedLabel says for people why no update ends a finding.
func WhyUnfixedLabel(w WhyUnfixed) string {
	switch w {
	case UnfixedNoData:
		return "No vendor data for this release"
	case UnfixedBuild:
		return "Another build than the vendor data is for"
	case UnfixedRestart:
		return "The update is installed, and the old program still runs"
	case UnfixedStop:
		return "The package was removed, and the old program still runs"
	case UnfixedUnread:
		return "What is installed could not be read"
	case UnfixedDisputed:
		return "The detection and the feed name different fixed versions"
	case UnfixedNewer:
		return "The vendor names a fix of an older version only"
	case UnfixedLivePatch:
		return "A live patch is installed, and perhaps not loaded"
	case UnfixedUndecided:
		return "The vendor has not decided yet"
	case UnfixedRelease:
		return "This release gets no fixes for everybody any more"
	case UnfixedBanner:
		return "Only the banner of the web server was read"
	case UnfixedNoFix:
		return "The vendor has no fixed version yet"
	case UnfixedSetting:
		return "No fixed version yet, a setting ends the exposure"
	case UnfixedSubscription:
		return "The fixed version needs a subscription"
	}
	return "Unknown reason"
}

// ExceptionScopeLabel is the name of a scope for people.
func ExceptionScopeLabel(s ExceptionScope) string {
	switch s {
	case ScopeFinding:
		return "One finding"
	case ScopeTag:
		return "A tag"
	case ScopeAll:
		return "All machines"
	}
	return "Unknown scope"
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

// TroubleLabel names the cause in a list of machines that were not checked.
func TroubleLabel(t Trouble) string {
	switch t {
	case TroubleKeyChanged:
		return "Host key changed"
	case TroubleKeyWaits, TroubleNotSetUp, TroubleNeverScanned:
		return "Never scanned"
	case TroubleOutdated:
		return "Not scanned lately"
	case TroubleRepaired:
		return "Works again"
	case TroubleLogin:
		return "Login failed"
	case TroubleNoAnswer, TroubleRefused:
		return "No connection"
	case TroubleTimeout:
		return "Not finished in time"
	case TroublePlatform:
		return "System cannot be read"
	case TroubleNoFacts:
		return "Nothing could be read"
	}
	return "Another problem"
}

// NextStepLabel is the next step for a machine that was not checked. It has
// one name on every page.
func NextStepLabel(t Trouble) string {
	switch t {
	case TroubleKeyChanged:
		return "Compare the two keys"
	case TroubleKeyWaits:
		return "Approve the host key"
	case TroubleNotSetUp:
		return "Finish adding it"
	case TroubleNeverScanned:
		return "Scan it"
	case TroubleOutdated, TroubleRepaired:
		return "Scan it again"
	case TroubleLogin:
		return "Install the key again"
	case TroubleNoAnswer, TroubleTimeout:
		return "Check the network path"
	case TroubleRefused:
		return "Check that sshd runs"
	}
	return "Look at the error"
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

// ScanStateLabel is the name of the state of a scan. A scan with errors is
// better named by their number, "6 not checked".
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

// FaultLabel says for people what is wrong with a false alarm.
func FaultLabel(f Fault) string {
	switch f {
	case FaultPatched:
		return "The package has the patch, and its version does not show it"
	case FaultCondition:
		return "The condition is not met, although the scan says so"
	case FaultRead:
		return "The wrong package or version was read"
	}
	return "Something else"
}

// MovementLabel says for people why the number of exposed findings changed.
func MovementLabel(k MovementKind) string {
	switch k {
	case MoveNew:
		return "New on a machine"
	case MoveContent:
		return "Found by a new detection"
	case MoveProven:
		return "Known before, proven now"
	case MoveBack:
		return "Came back"
	case MoveFixed:
		return "Closed, fixed version read"
	case MoveAccepted:
		return "Risk accepted"
	case MoveUncovered:
		return "An exception ended"
	}
	return "Verdict changed, detection or machine gone"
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
