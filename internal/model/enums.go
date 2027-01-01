package model

// Verdict is the outcome of one detection on one target (SPEC section 5).
type Verdict string

const (
	// VerdictExposed: affected by version and either no exposure condition is
	// defined or the condition is true and no mitigation is true.
	VerdictExposed Verdict = "exposed"
	// VerdictPotential: a remote probe matched. Probes can add or raise a
	// finding and can never clear or lower one.
	VerdictPotential Verdict = "potential"
	// VerdictAffectedExposureUnknown: affected by version, the exposure
	// condition could not be decided and no mitigation is known to be true.
	VerdictAffectedExposureUnknown Verdict = "affected_exposure_unknown"
	// VerdictAffectedNotExposed: affected by version, and the exposure
	// condition is false or a mitigation is true.
	VerdictAffectedNotExposed Verdict = "affected_not_exposed"
	// VerdictVersionUnknown: the package is installed but no row covers the
	// target's distribution and release.
	VerdictVersionUnknown Verdict = "version_unknown"
	// VerdictNotAffected: the installed version is outside the affected range
	// or the row says not_affected.
	VerdictNotAffected Verdict = "not_affected"
	// VerdictNotApplicable: the package is not installed for any row. This is
	// "no finding": it is counted in the summary and never listed.
	VerdictNotApplicable Verdict = "not_applicable"
)

// Verdicts returns every verdict, most urgent first. Reports and counts use
// this order.
func Verdicts() []Verdict {
	return []Verdict{
		VerdictExposed, VerdictPotential, VerdictAffectedExposureUnknown,
		VerdictAffectedNotExposed, VerdictVersionUnknown, VerdictNotAffected,
		VerdictNotApplicable,
	}
}

// Valid reports whether v is one of the defined verdicts.
func (v Verdict) Valid() bool {
	for _, x := range Verdicts() {
		if v == x {
			return true
		}
	}
	return false
}

// Affected reports whether the verdict means "version-applicable": exposed,
// affected_not_exposed or affected_exposure_unknown. Priority equals severity
// for these, apart from the lowering rule in SPEC section 5.
func (v Verdict) Affected() bool {
	return v == VerdictExposed || v == VerdictAffectedNotExposed || v == VerdictAffectedExposureUnknown
}

// Listed reports whether a result with this verdict appears as a finding in
// the default report. not_affected and not_applicable are only counted.
func (v Verdict) Listed() bool {
	return v.Valid() && v != VerdictNotAffected && v != VerdictNotApplicable
}

// Actionable reports whether the verdict makes the CLI exit with ExitFindings:
// exposed or potential.
func (v Verdict) Actionable() bool {
	return v == VerdictExposed || v == VerdictPotential
}

// Applicability is the version half of a verdict: what the rows say about the
// installed package, before exposure logic is looked at.
type Applicability string

const (
	ApplicabilityAffected       Applicability = "affected"
	ApplicabilityNotAffected    Applicability = "not_affected"
	ApplicabilityVersionUnknown Applicability = "version_unknown"
	ApplicabilityNotApplicable  Applicability = "not_applicable"
)

// Basis is the machine-readable reason for a verdict. Each row of the verdict
// table in SPEC section 5 has one.
type Basis string

const (
	BasisVersion           Basis = "version"             // not_affected: decided by version or row status
	BasisNoRow             Basis = "no_row_for_platform" // version_unknown
	BasisUnconditional     Basis = "unconditional"       // exposed: no exposure condition defined
	BasisConditionMet      Basis = "condition_met"       // exposed: condition true, no mitigation true
	BasisPreconditionFalse Basis = "precondition_false"  // affected_not_exposed: condition false
	BasisMitigationApplied Basis = "mitigation_applied"  // affected_not_exposed: a mitigation is true
	BasisExposureUnknown   Basis = "exposure_unknown"    // affected_exposure_unknown: lists missing facts
	BasisNotInstalled      Basis = "not_installed"       // not_applicable
	BasisRemoteBanner      Basis = "remote_banner"       // potential: a probe matched
	BasisPlatformEOL       Basis = "platform_eol"        // exposed: the release gets no security fixes any more
	BasisUndetermined      Basis = "undetermined"        // version_unknown: the feed names the package and gives no answer
	BasisRetired           Basis = "retired"             // exposed: the model or the program gets no security fixes any more
	BasisTriedOpen         Basis = "tried_open"          // exposed: a real test found the one door open that the flaw needs
)

// Confidence says what kind of observation a finding rests on.
type Confidence string

const (
	ConfidenceLocal        Confidence = "local"         // facts collected on the target
	ConfidenceRemoteBanner Confidence = "remote_banner" // unauthenticated HTTP fingerprint
	// ConfidenceVendorAPI: the exact version, from the maker's own interface, on a device
	// whose identity a person has approved. ConfidenceRemoteBuild: the same, and nobody
	// has approved who answers. Such a finding is potential.
	ConfidenceVendorAPI   Confidence = "vendor_api"
	ConfidenceRemoteBuild Confidence = "remote_build"
	// ConfidenceLibraryOnDisk: a library lies in a directory, and no process is known to
	// use it. Such a finding is potential.
	ConfidenceLibraryOnDisk Confidence = "library_on_disk"
)

// Tier is the validation tier of a detection (SPEC section 3).
type Tier string

const (
	TierT1    Tier = "T1"    // lab-validated on the fixtures listed in validation.fixtures
	TierT2    Tier = "T2"    // authoritative structured data only, no exposure logic
	TierT3    Tier = "T3"    // advisory-derived and reviewed
	TierDraft Tier = "draft" // never released
)

// Valid reports whether t is a defined tier.
func (t Tier) Valid() bool {
	return t == TierT1 || t == TierT2 || t == TierT3 || t == TierDraft
}

// Released reports whether content of this tier may appear in a signed index.
func (t Tier) Released() bool { return t == TierT1 || t == TierT2 || t == TierT3 }

// Ecosystem selects how an applicability row is matched and compared.
type Ecosystem string

const (
	EcosystemDeb     Ecosystem = "deb"
	EcosystemRPM     Ecosystem = "rpm"
	EcosystemAPK     Ecosystem = "apk"
	EcosystemProduct Ecosystem = "product"
)

// Version comparison schemes accepted by vercmp.Compare and by probes.
const (
	SchemeDeb     = "deb"
	SchemeRPM     = "rpm"
	SchemeAPK     = "apk"
	SchemeGeneric = "generic"
)

// Valid reports whether e is a defined ecosystem.
func (e Ecosystem) Valid() bool {
	return e == EcosystemDeb || e == EcosystemRPM || e == EcosystemAPK || e == EcosystemProduct
}

// Scheme returns the comparison scheme for rows of this ecosystem: the native
// scheme for deb, rpm and apk, and "generic" for product. It returns "" for an
// unknown ecosystem.
func (e Ecosystem) Scheme() string {
	switch e {
	case EcosystemDeb:
		return SchemeDeb
	case EcosystemRPM:
		return SchemeRPM
	case EcosystemAPK:
		return SchemeAPK
	case EcosystemProduct:
		return SchemeGeneric
	}
	return ""
}

// Manager returns the package manager whose packages rows of this ecosystem
// apply to ("dpkg", "rpm", "apk"), or "" for product rows.
func (e Ecosystem) Manager() string {
	switch e {
	case EcosystemDeb:
		return ManagerDpkg
	case EcosystemRPM:
		return ManagerRPM
	case EcosystemAPK:
		return ManagerAPK
	}
	return ""
}

// Package managers reported in PkgFact.Manager.
const (
	ManagerDpkg = "dpkg"
	ManagerRPM  = "rpm"
	ManagerAPK  = "apk"
)

// PackageKind says whether a row names a binary or a source package.
type PackageKind string

const (
	PackageBinary PackageKind = "binary"
	PackageSource PackageKind = "source"
)

// RowStatus is the fix state a row records for one platform.
type RowStatus string

const (
	StatusFixed       RowStatus = "fixed"        // Fixed holds the first fixed version
	StatusUnfixed     RowStatus = "unfixed"      // affected, no fixed version exists
	StatusNotAffected RowStatus = "not_affected" // the platform never shipped the flaw
)

// Origin says where the observable in an exposure or mitigation came from.
type Origin string

const (
	OriginQuoted Origin = "quoted" // stated by the vendor in the quoted evidence
	OriginModel  Origin = "model"  // supplied by the author or the model
)

// Level is the shared scale for severity labels and priorities.
type Level string

const (
	LevelCritical Level = "critical"
	LevelHigh     Level = "high"
	LevelMedium   Level = "medium"
	LevelLow      Level = "low"
	LevelInfo     Level = "info"
	LevelUnknown  Level = "unknown" // the vendor has not rated it yet
)

// Levels returns every level, highest first, with unknown last.
func Levels() []Level {
	return []Level{LevelCritical, LevelHigh, LevelMedium, LevelLow, LevelInfo, LevelUnknown}
}

// Valid reports whether l is a defined level.
func (l Level) Valid() bool { return l.Rank() >= 0 }

// Rank orders levels for sorting: critical 5, high 4, medium 3, low 2, info 1,
// unknown 0. It returns -1 for a value that is not a level.
func (l Level) Rank() int {
	switch l {
	case LevelCritical:
		return 5
	case LevelHigh:
		return 4
	case LevelMedium:
		return 3
	case LevelLow:
		return 2
	case LevelInfo:
		return 1
	case LevelUnknown:
		return 0
	}
	return -1
}

// Lower returns the level one step below l, which is what "lowered one level"
// means in SPEC section 5. info and unknown are returned unchanged: there is
// nothing below info, and an unrated severity cannot be lowered.
func (l Level) Lower() Level {
	switch l {
	case LevelCritical:
		return LevelHigh
	case LevelHigh:
		return LevelMedium
	case LevelMedium:
		return LevelLow
	case LevelLow:
		return LevelInfo
	}
	return l
}

// Transports named in facts and reports.
const (
	TransportLocal  = "local"
	TransportRootfs = "rootfs"
	TransportSSH    = "ssh"
	TransportDocker = "docker"
	TransportFacts  = "facts" // a recorded document
	TransportSNMP   = "snmp"  // a device, over SNMPv3
	TransportAPI    = "api"   // a device, over an interface of its maker
	TransportHTTP   = "http"  // probe-only targets. Never appears in a facts document.
)

// Signature algorithm of the prototype trust scheme.
const AlgorithmEd25519 = "ed25519"

// CompareFunc compares two versions under a scheme ("deb", "rpm", "apk",
// "generic"). It returns -1, 0 or 1, or an error when the scheme is unknown or
// a version cannot be parsed. vercmp.Compare has this type. Packages that must
// not import vercmp take a CompareFunc from their caller.
type CompareFunc func(scheme, a, b string) (int, error)
