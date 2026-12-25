// Broken is a new version of the program that does not work. It accepts the
// configuration and does everything else that provaset does, but when it is
// started as the console it writes into the database file and ends. An update to
// it has to be taken back, with the data of before.
//
// It stands in the image in the place of provaset, which is next to it as
// provaset.real. See run.sh.
package main

import (
	"fmt"
	"os"
	"syscall"
)

func main() {
	if len(os.Args) > 2 && os.Args[1] == "console" && os.Args[2] == "--config" {
		if err := os.WriteFile("/console/data/console.db", []byte("a new form that the old version cannot read"), 0o600); err != nil {
			fmt.Fprintln(os.Stderr, err)
		}
		fmt.Fprintln(os.Stderr, "provaset console: this version is broken on purpose")
		os.Exit(2)
	}
	err := syscall.Exec("/usr/local/bin/provaset.real", append([]string{"provaset"}, os.Args[1:]...), os.Environ())
	fmt.Fprintln(os.Stderr, err)
	os.Exit(2)
}
