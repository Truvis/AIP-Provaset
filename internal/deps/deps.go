// Package deps pins the third-party modules the project is allowed to use.
//
// It blank-imports every provisioned package so that "go mod tidy" keeps them
// in go.mod and go.sum before the packages that really use them are written.
// Nothing imports this package. Remove an import here only when the module is
// dropped from docs/THIRD_PARTY.md as well.
package deps

import (
	// CEL: expression language for exposure and mitigation logic (internal/eval).
	_ "github.com/google/cel-go/cel"
	_ "github.com/google/cel-go/checker"
	_ "github.com/google/cel-go/common/types"
	_ "github.com/google/cel-go/common/types/ref"
	_ "github.com/google/cel-go/common/types/traits"
	_ "github.com/google/cel-go/ext"
	_ "github.com/google/cel-go/interpreter"

	// Native package version comparison (internal/vercmp).
	_ "github.com/knqyf263/go-apk-version"
	_ "github.com/knqyf263/go-deb-version"
	_ "github.com/knqyf263/go-rpm-version"

	// RPM database reader: bdb, ndb and sqlite backends (internal/collect).
	_ "github.com/knqyf263/go-rpmdb/pkg"

	// Pure Go SQLite driver registered as "sqlite". go-rpmdb needs it to read
	// the sqlite rpm database used by RHEL 9 and later and by Fedora.
	_ "github.com/glebarez/go-sqlite"

	// JSON Schema draft 2020-12 validation (internal/eval, internal/content).
	_ "github.com/santhosh-tekuri/jsonschema/v6"

	// SSH transport and Ed25519 helpers (internal/collect, internal/content).
	_ "golang.org/x/crypto/ssh"
	_ "golang.org/x/crypto/ssh/agent"
	_ "golang.org/x/crypto/ssh/knownhosts"

	// zstd, the packing of the advisories that Fedora keeps on a machine
	// (internal/advice).
	_ "github.com/klauspost/compress/zstd"

	// YAML for the "provaset run" configuration file (internal/scan).
	_ "gopkg.in/yaml.v3"
)
