// Command consolestubs writes the Unimplemented types of
// internal/console/core: one per interface that is marked with the directive
// "//console:service". Every method of such a type returns an error of code
// not_implemented, or does nothing when the method has no error result.
//
// It reads the package in the current directory and is run by "go generate".
// A test in internal/console/core fails when its output is out of date.
package main

import (
	"flag"
	"fmt"
	"os"

	"vscan/internal/tools/consolestubs/stubs"
)

func main() {
	out := flag.String("out", "unimplemented.go", "file to write, in the current directory")
	flag.Parse()
	src, err := stubs.Generate(".", *out)
	if err == nil {
		err = os.WriteFile(*out, src, 0o644)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "consolestubs:", err)
		os.Exit(1)
	}
}
