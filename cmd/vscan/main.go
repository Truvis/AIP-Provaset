// Command vscan is the scanner CLI (docs/SPEC.md section 8).
//
// This file is a placeholder that only knows "vscan version". The integrator
// writes the real command set: content pull, content status, lint, test,
// eval, facts, scan and run.
package main

import (
	"fmt"
	"os"

	"vscan/internal/model"
	"vscan/internal/scan"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "version" {
		fmt.Printf("vscan %s\n", scan.Version())
		return
	}
	fmt.Fprintln(os.Stderr, "vscan: only \"vscan version\" exists in this build")
	os.Exit(model.ExitError)
}
