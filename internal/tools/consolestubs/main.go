// Command consolestubs writes the Unimplemented types of
// internal/console/core: one per interface that is marked with the directive
// "//console:service". Every method of such a type returns an error of code
// not_implemented, or does nothing when the method has no error result.
//
// With -doc it also writes the interfaces of the package into the marked part
// of a document, docs/CONSOLE_API.md.
//
// It reads the package in the current directory and is run by "go generate".
// A test in internal/console/core fails when its output is out of date.
package main

import (
	"flag"
	"fmt"
	"os"

	"provaset/internal/tools/consolestubs/stubs"
)

func main() {
	out := flag.String("out", "unimplemented.go", "file to write, in the current directory")
	doc := flag.String("doc", "", "document to update")
	flag.Parse()
	src, err := stubs.Generate(".", *out)
	if err == nil {
		err = os.WriteFile(*out, src, 0o644)
	}
	if err == nil && *doc != "" {
		err = updateDoc(*doc)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "consolestubs:", err)
		os.Exit(1)
	}
}

func updateDoc(name string) error {
	old, err := os.ReadFile(name)
	if err != nil {
		return err
	}
	text, err := stubs.Document(".", old)
	if err != nil {
		return err
	}
	return os.WriteFile(name, text, 0o644)
}
