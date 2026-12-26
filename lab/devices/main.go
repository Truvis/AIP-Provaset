// Command devices plays devices on this machine, so that the scanner can be tried on
// more systems than anybody has. It is a tool of the lab and no part of the product.
//
//	devices --dir DIRECTORY
//
// It reads one line of JSON, a list of machines such as
//
//	[{"system":"fortios","version":"7.4.12"},{"system":"vcenter","version":"8.0.2-22385739"}]
//
// and starts one device for each, on a free port of 127.0.0.1, with the version in the
// form that its maker writes. It answers with one line of JSON, the list of the targets,
// and writes DIRECTORY/devices.yaml with their identities and secrets for "provaset scan
// --devices". The devices are gone when the input ends.
//
// A version that the way in cannot say, as the small update of a Synology, is left out.
// "provaforge.attacked --prove" uses this. What it shows is that the scanner understands
// an answer of the documented form. It shows nothing about a real device.
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type machine struct {
	System  string `json:"system"`
	Version string `json:"version"`
}

// played is a device that runs.
type played struct {
	target string
	access []string          // lines of its entry in devices.yaml, without the target
	files  map[string]string // secrets, by the name of the file
}

func main() {
	dir := flag.String("dir", "", "where devices.yaml and the secrets go")
	flag.Parse()
	if err := run(*dir); err != nil {
		fmt.Fprintln(os.Stderr, "devices:", err)
		os.Exit(1)
	}
}

func run(dir string) error {
	if dir == "" {
		return errors.New("--dir is missing")
	}
	in := bufio.NewReader(os.Stdin)
	line, err := in.ReadBytes('\n')
	if err != nil {
		return err
	}
	var machines []machine
	if err := json.Unmarshal(line, &machines); err != nil {
		return err
	}
	var list strings.Builder
	list.WriteString("version: 1\ndevices:\n")
	targets := make([]string, len(machines))
	for i, m := range machines {
		p, err := play(m)
		if err != nil {
			return fmt.Errorf("%s %s: %w", m.System, m.Version, err)
		}
		targets[i] = p.target
		fmt.Fprintf(&list, "  - target: %s\n", p.target)
		for _, line := range p.access {
			fmt.Fprintf(&list, "    %s\n", strings.ReplaceAll(line, "{n}", fmt.Sprint(i)))
		}
		for name, text := range p.files {
			if err := os.WriteFile(filepath.Join(dir, strings.ReplaceAll(name, "{n}", fmt.Sprint(i))), []byte(text+"\n"), 0o600); err != nil {
				return err
			}
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "devices.yaml"), []byte(list.String()), 0o600); err != nil {
		return err
	}
	if err := json.NewEncoder(os.Stdout).Encode(targets); err != nil {
		return err
	}
	_, _ = in.ReadBytes(0) // until the input ends
	return nil
}

// play starts one device.
func play(m machine) (*played, error) {
	for _, way := range []func(machine) (*played, error){playVSphere, playWeb, playShell, playSNMP} {
		if p, err := way(m); p != nil || err != nil {
			return p, err
		}
	}
	return nil, errors.New("nobody plays this system")
}
