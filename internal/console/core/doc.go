// Package core holds what the pages, the JSON API, the scan engine, the
// reports and the store of the console share: the principal and the roles,
// the domain types, the errors, the interfaces of the services and of the
// storage, and the rules that need nothing but data.
//
// One file per area. Each area file holds, in this order, the types, the
// service interface that pages and API call, and the two storage interfaces
// (Reader for queries, Writer for changes) that internal/console/store
// implements.
//
// Three rules keep the seams clean:
//
//   - This package imports internal/model, the standard library and
//     golang.org/x/crypto/ssh for the format of keys, nothing else. Everything
//     may import it.
//   - Every service method takes the acting principal and checks what it may
//     do with Principal.Require and Principal.RequireProof, even when the
//     router has checked already (CONSOLE.md C3).
//   - A service interface is implemented by the package that
//     docs/CONSOLE_API.md names. Until then unimplemented.go answers with an
//     error of code not_implemented. An implementation embeds the matching
//     Unimplemented type, so that a method added here later does not break it.
//
// Secrets: a type that a page, the API or a report can see never has a field
// for a secret. Encrypted secrets have the type Sealed and appear only in
// storage types, which are not JSON-encoded.
package core

//go:generate go run provaset/internal/tools/consolestubs -out unimplemented.go -doc ../../../docs/CONSOLE_API.md
