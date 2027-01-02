// Package brand holds the product name and the version strings that a user
// reads. Every page, message, report and mail takes the name from here, so
// that a change of name is a change of one line.
//
// Command is the name of the binary. Text that tells a user what to type uses
// Command, every other text uses Name.
package brand

import (
	"runtime/debug"
	"sync"

	"provaset/internal/model"
)

const (
	// Name is the product name.
	Name = "Provaset"
	// Command is the name of the binary, as a user types it.
	Command = "provaset"
	// Version is the version of the product. The console and the scanner are
	// one binary and have one version.
	Version = model.EngineVersion
	// Repository is where the product and its content come from. What people write there is public.
	Repository = "https://github.com/Truvis/AIP-Provaset"
)

// Full is the name with the version: "Provaset 0.1.0".
func Full() string { return Name + " " + Version }

// UserAgent is what the console calls itself in an HTTP request it sends:
// "Provaset/0.1.0". It names nothing about the installation.
func UserAgent() string { return Name + "/" + Version }

// Build is the version with the source revision the binary was built from,
// when the build recorded one: "0.1.0 (4de10b8f1c2a)" or
// "0.1.0 (4de10b8f1c2a, modified)".
func Build() string { return build() }

var build = sync.OnceValue(func() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return Version
	}
	return describe(info.Settings)
})

func describe(settings []debug.BuildSetting) string {
	var revision string
	modified := false
	for _, s := range settings {
		switch s.Key {
		case "vcs.revision":
			revision = s.Value
		case "vcs.modified":
			modified = s.Value == "true"
		}
	}
	if revision == "" {
		return Version
	}
	if len(revision) > 12 {
		revision = revision[:12]
	}
	if modified {
		revision += ", modified"
	}
	return Version + " (" + revision + ")"
}
