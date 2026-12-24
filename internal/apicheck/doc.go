// Package apicheck holds compile-time checks of the exported API that
// docs/API.md promises. It has no code of its own: the checks are in the
// test file and run as part of "go vet ./..." and "go test ./...".
//
// If a signature listed in docs/API.md changes, this package stops
// compiling. Change docs/API.md, this package and every caller in the same
// commit.
package apicheck
