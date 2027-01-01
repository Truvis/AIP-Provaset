// Package schema embeds the JSON Schemas (draft 2020-12) that define the
// provaset document formats, and validates documents against them.
//
// The schemas refer to each other by relative $ref (for example the detection
// schema uses facts.schema.json for embedded test facts), so a validator must
// register all of them under their $id before compiling any of them. Validate and
// Compiled do that for Go callers. docs/API.md shows the same for Python.
package schema

import (
	_ "embed"
)

// BaseURL is the $id prefix shared by all schemas. The host is under the
// reserved .example TLD and is never fetched.
const BaseURL = "https://provaset.example/schema/"

// Schema ids. Pass one of these to Validate.
const (
	DetectionID = BaseURL + "detection.schema.json"
	IndexID     = BaseURL + "index.schema.json"
	FactsID     = BaseURL + "facts.schema.json"
	ReportID    = BaseURL + "report.schema.json"
	BundleID    = BaseURL + "bundle.schema.json"
	CatalogueID = BaseURL + "catalogue.schema.json"
	RealTestID  = BaseURL + "realtest.schema.json"
)

// References to definitions that have no schema file of their own.
const (
	SignatureRef   = IndexID + "#/$defs/signature"
	PublicKeyRef   = IndexID + "#/$defs/public_key"
	PrivateKeyRef  = IndexID + "#/$defs/private_key"
	FactRequestRef = FactsID + "#/$defs/fact_request"
	ProbeRef       = DetectionID + "#/$defs/probe"
	FindingRef     = ReportID + "#/$defs/finding"
	RowsHeaderRef  = BundleID + "#/$defs/rows_header"
	RowsLineRef    = BundleID + "#/$defs/rows_line"
	MetaHeaderRef  = BundleID + "#/$defs/meta_header"
	MetaLineRef    = BundleID + "#/$defs/meta_line"
	SignalsRef     = BundleID + "#/$defs/signals"
	RealTestSetRef = RealTestID + "#/$defs/set"
	ProofRef       = RealTestID + "#/$defs/proof"
	NoRealTestRef  = RealTestID + "#/$defs/none"
)

// Detection is schema/detection.schema.json (SPEC section 3 and 6).
//
//go:embed detection.schema.json
var Detection []byte

// Index is schema/index.schema.json (SPEC section 7).
//
//go:embed index.schema.json
var Index []byte

// Facts is schema/facts.schema.json (SPEC section 4).
//
//go:embed facts.schema.json
var Facts []byte

// Report is schema/report.schema.json (SPEC section 8).
//
//go:embed report.schema.json
var Report []byte

// Bundle is schema/bundle.schema.json (SPEC section 7.1). It describes the
// lines inside a bundle file. The engine reads bundles with its own strict
// parser (internal/rows), because a schema check per line would take longer
// than the rest of the load. Tests keep the two in step.
//
//go:embed bundle.schema.json
var Bundle []byte

// Catalogue is schema/catalogue.schema.json (docs/CONTENT_LAYOUT.md section 6).
//
//go:embed catalogue.schema.json
var Catalogue []byte

// RealTest is schema/realtest.schema.json (docs/REAL_TESTS.md section 7).
//
//go:embed realtest.schema.json
var RealTest []byte

// All returns the embedded schemas keyed by $id.
func All() map[string][]byte {
	return map[string][]byte{
		DetectionID: Detection,
		IndexID:     Index,
		FactsID:     Facts,
		ReportID:    Report,
		BundleID:    Bundle,
		CatalogueID: Catalogue,
		RealTestID:  RealTest,
	}
}
