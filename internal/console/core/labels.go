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
	case FindingResolved:
		return "Resolved"
	case FindingRetired:
		return "Retired, no longer checked"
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
	}
	return "The detection no longer applies"
}
