// Package model holds the types shared by every provaset package: facts,
// detections, the content index, findings and reports. They mirror the JSON
// formats in docs/SPEC.md and the schemas in schema/.
//
// The package has no dependencies outside the standard library and holds no
// logic beyond small helpers (enum checks, canonical unknown paths, the fact
// request allowlist, nil-slice normalisation). Other internal packages use
// only these types and standard library types in their exported signatures,
// so they never need to import each other.
//
// JSON conventions used throughout:
//
//   - A nullable string in the SPEC ("fixed": null) is a plain Go string. Null
//     and absent both decode to "" and "" is left out when encoding. An empty
//     version or name is never a legitimate value.
//   - Slices and maps that may be absent use the omitzero tag: nil is left
//     out, an empty non-nil value is written as [] or {}. For facts this
//     carries meaning: nil means "not collected", empty means "collected and
//     there was nothing".
//   - Slices that the schemas require are written without an omit tag. Call
//     Normalize on a Report, Finding, Facts or Index before encoding so that
//     nil slices become [] instead of null.
package model

import "errors"

// ErrNotImplemented is wrapped by every function of a package that has not
// been written yet. Test for it with errors.Is.
var ErrNotImplemented = errors.New("not implemented")

// SchemaVersion is the schema_version of detections. An index and a report
// have versions of their own: IndexSchema11 and ReportSchemaVersion.
const SchemaVersion = "1.0"

// EngineVersion is the scanner engine version. The content index names the
// lowest engine version that may load it (min_engine).
const EngineVersion = "0.6.0"

// Size caps for content files (SPEC section 7).
const (
	MaxIndexBytes     = 5 << 20   // 5 MB
	MaxSignatureBytes = 16 << 10  // 16 KB, generous for a small JSON object
	MaxDetectionBytes = 256 << 10 // 256 KB

	MaxBundleBytes     = 32 << 20  // 32 MB, compressed
	MaxBundleRawBytes  = 64 << 20  // 64 MB, unpacked
	MaxBundlesRawBytes = 512 << 20 // 512 MB, all bundles of one index unpacked
	MaxIntelBytes      = 4 << 20   // 4 MB, a file with links to threat reports
)

// Process exit codes of the provaset CLI (SPEC section 8).
const (
	ExitOK       = 0 // no exposed or potential findings
	ExitFindings = 1 // at least one exposed or potential finding
	ExitError    = 2 // usage or runtime error
	ExitContent  = 3 // content verification failure
)
