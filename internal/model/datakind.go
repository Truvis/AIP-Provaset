package model

import (
	"strings"
	"time"
)

// DataKind is one of the four kinds of version data. A content can lack one as a whole,
// and then nothing of that kind is compared on any machine. provaforge/gather/kinds.py
// sorts the files by the same rule.
type DataKind string

const (
	DataLinux    DataKind = "linux"    // packages of Linux distributions
	DataPrograms DataKind = "programs" // programs and libraries that no distribution packages
	DataWindows  DataKind = "windows"  // Windows and the products of Microsoft
	DataNetwork  DataKind = "network"  // network devices and virtualisation
)

// DataKinds returns the kinds in the order in which a person reads them.
func DataKinds() []DataKind { return []DataKind{DataLinux, DataPrograms, DataWindows, DataNetwork} }

// Words is the kind in the words of a reader, to stand inside of a sentence.
func (k DataKind) Words() string {
	switch k {
	case DataLinux:
		return "packages of Linux distributions"
	case DataPrograms:
		return "programs and libraries that no distribution packages"
	case DataWindows:
		return "Windows and the products of Microsoft"
	case DataNetwork:
		return "network devices and virtualisation"
	}
	return string(k)
}

// DataKindOf returns the kind of a rows file, by the names in its entry.
func DataKindOf(distro, feed string) DataKind {
	part := false
	switch distro {
	case "programs", "windows-programs", "maven", "npm", "pypi", "composer":
		part = true
	}
	switch {
	case strings.HasPrefix(distro, "windows-") && !part, feed == "msrc-cvrf":
		return DataWindows
	case part, strings.HasPrefix(feed, "maker-"):
		return DataPrograms
	case feed == "cve-list":
		return DataNetwork
	}
	return DataLinux
}

// KindsFor returns the kinds of version data that say something about a machine. Empty
// for one whose system is not known.
func KindsFor(os *OSFact, dev *DeviceFact) []DataKind {
	switch {
	case dev != nil:
		return []DataKind{DataNetwork}
	case os == nil:
		return nil
	case os.ID == "macos":
		return []DataKind{DataPrograms}
	case strings.HasPrefix(os.ID, "windows"):
		return []DataKind{DataWindows, DataPrograms}
	}
	return []DataKind{DataLinux, DataPrograms}
}

// DataKindState says what a content holds of one kind of version data.
type DataKindState struct {
	Kind  DataKind `json:"kind"`
	Words string   `json:"words"`
	// Files is the number of files that can be used. With 0 nothing of the kind is compared
	// anywhere, and every report about a machine that needs it says so.
	Files      int `json:"files"`
	Statements int `json:"statements"` // about one flaw in one package, program or system
	// Oldest and Newest say from when the data is.
	Oldest time.Time `json:"oldest,omitzero"`
	Newest time.Time `json:"newest,omitzero"`
	// Attacked is how many flaws on CISA's list a file of the kind calls affected in some
	// version. One flaw can stand in several kinds.
	Attacked int `json:"attacked"`
}
