package core

import (
	"encoding/base64"
	"strings"
	"time"

	"provaset/internal/model"
)

// FixKind says what ends a finding. The groups of /fixes are kept apart by it.
type FixKind string

const (
	// FixUpdate: a package update with a known version.
	FixUpdate FixKind = "update"
	// FixSubscription: the vendor has a fixed version for customers with a
	// subscription only.
	FixSubscription FixKind = "subscription"
	// FixSetting: there is no fixed version, and a setting ends the exposure.
	FixSetting FixKind = "setting"
	// FixNone: affected, and the vendor has no fixed version.
	FixNone FixKind = "no_fix"
	// FixUnknown: the finding names no package of a version row. That is so
	// for banners of web servers and for platforms without rows.
	FixUnknown FixKind = "unknown"
)

// FixKinds returns every kind in the order a page lists them.
func FixKinds() []FixKind {
	return []FixKind{FixUpdate, FixSetting, FixSubscription, FixNone, FixUnknown}
}

// Fix names what ends a finding: a package of a distribution release. Findings
// with an equal Fix end together.
type Fix struct {
	Kind      FixKind         `json:"kind"`
	Ecosystem model.Ecosystem `json:"ecosystem,omitempty"`
	Distro    string          `json:"distro,omitempty"`
	Release   string          `json:"release,omitempty"`
	// Package is the package of the version row, which is the source package
	// for most distributions.
	Package string `json:"package,omitempty"`
}

// FixOf reads the Fix from a scanner result. setting says that the detection
// names a setting that ends the exposure.
//
// No version row can say today that a fix needs a subscription. FixSubscription
// is here for the day it can.
func FixOf(f *model.Finding, setting bool) Fix {
	if f == nil || f.MatchedRow == nil {
		return Fix{Kind: FixUnknown}
	}
	row := f.MatchedRow
	fix := Fix{Kind: FixNone, Ecosystem: row.Ecosystem, Distro: row.Distro, Release: row.Release, Package: row.Package}
	switch {
	case row.Fixed != "":
		fix.Kind = FixUpdate
	case setting:
		fix.Kind = FixSetting
	}
	return fix
}

// Key identifies the group in a URL.
func (f Fix) Key() string { return base64.RawURLEncoding.EncodeToString([]byte(f.join())) }

// join is the group as the store keeps it. No part can hold the separator:
// it is replaced, so that two groups never get one key by accident.
func (f Fix) join() string {
	parts := []string{string(f.Kind), string(f.Ecosystem), f.Distro, f.Release, f.Package}
	for i, p := range parts {
		parts[i] = strings.ReplaceAll(p, "|", "/")
	}
	return strings.Join(parts, "|")
}

// StoredFix is the text under which the store keeps a Fix, FixFromStored reads
// it back.
func StoredFix(f Fix) string { return f.join() }

// FixFromStored is the inverse of StoredFix.
func FixFromStored(s string) (Fix, bool) {
	p := strings.Split(s, "|")
	if len(p) != 5 {
		return Fix{}, false
	}
	return Fix{Kind: FixKind(p[0]), Ecosystem: model.Ecosystem(p[1]), Distro: p[2], Release: p[3], Package: p[4]}, true
}

// ParseFixKey reads a key from a URL.
func ParseFixKey(key string) (Fix, error) {
	data, err := base64.RawURLEncoding.DecodeString(key)
	fix, ok := FixFromStored(string(data))
	if err != nil || !ok || len(data) > 1024 {
		return Fix{}, NotFoundf("There is no such group of findings.")
	}
	return fix, nil
}

// FixGroup is one row of /fixes: the findings that one update ends.
type FixGroup struct {
	Key string `json:"key"`
	Fix
	// FixedVersion is the lowest version that ends all of them: the highest
	// one among their fixed versions. It is "" when they cannot be compared,
	// and Versions then lists them.
	FixedVersion string   `json:"fixed_version,omitempty"`
	Versions     []string `json:"versions,omitempty"`
	Machines     int      `json:"machines"`
	// Findings is how many the update closes, Detections how many different
	// ones, Exposed how many of the findings are exposed and ByVersion how
	// many of them by version alone. No finding is in both.
	Findings   int         `json:"findings"`
	Detections int         `json:"detections"`
	Exposed    int         `json:"exposed"`
	ByVersion  int         `json:"by_version"`
	KEV        bool        `json:"kev"`
	Priority   model.Level `json:"priority"`
	// DueAt is the earliest target date in the group.
	DueAt time.Time `json:"due_at,omitzero"`
	// Owners are the owners of its machines, the one with the most first.
	Owners []OwnerCount `json:"owners,omitempty"`
	// Names are the first machines by name, at most MaxFixNames. They are set
	// only when the filter names one owner: a team wants to see where its work
	// is.
	Names []MachineRef `json:"machine_names,omitempty"`
	// Installed are the installed binary packages that are built from Package
	// on its machines, for the command that updates them. Only Findings.Fix
	// sets it. Empty when it is not known, and no command is then shown.
	Installed []string `json:"installed,omitempty"`
}

// MaxFixNames is the most machines that a group names.
const MaxFixNames = 12

// Platform is the release that a fix is for, "debian 12". It is "" for a
// product that no distribution ships and for a finding without a version row.
func (f Fix) Platform() string { return strings.TrimSpace(f.Distro + " " + f.Release) }

// WithoutUpdate is what the page of the updates has below them.
type WithoutUpdate struct {
	// Findings is the number of findings that no update closes today, Groups
	// are these findings by package, system and reason, the largest group
	// first, at most MaxWithoutUpdate.
	Findings int           `json:"findings"`
	Groups   []UnfixedPart `json:"groups"`
	// More is true when there are more groups.
	More bool `json:"more"`
	// Settings are the settings that end an exposure until the update is
	// installed, one for each mitigation of a detection with exposed findings.
	Settings []SettingFix `json:"settings"`
}

// MaxWithoutUpdate is the most groups of WithoutUpdate.
const MaxWithoutUpdate = 200

// UnfixedPart are findings of one package on one system that no update ends.
type UnfixedPart struct {
	Package string     `json:"package"`
	System  string     `json:"system"`
	Why     WhyUnfixed `json:"why"`
	// Machine is set when all of them are on one machine.
	Machine  *MachineRef `json:"machine,omitempty"`
	Machines int         `json:"machines"`
	Findings int         `json:"findings"`
}

// WhyUnfixed says why no update ends a finding.
type WhyUnfixed string

const (
	// UnfixedNoData: no row of version data covers the release.
	UnfixedNoData WhyUnfixed = "no_vendor_data"
	// UnfixedBanner: only the banner of a web server was read.
	UnfixedBanner WhyUnfixed = "banner_only"
	// UnfixedNoFix: the vendor has no fixed version.
	UnfixedNoFix WhyUnfixed = "no_fix"
	// UnfixedSetting: the vendor has none, and a setting ends the exposure.
	UnfixedSetting WhyUnfixed = "setting"
	// UnfixedSubscription: the fixed version is for customers with a
	// subscription.
	UnfixedSubscription WhyUnfixed = "subscription"
)

// WhyUnfixedOf reads the reason from a finding. ok is false for a finding that
// an update ends.
func WhyUnfixedOf(f Finding) (why WhyUnfixed, ok bool) {
	switch {
	case f.Fix.Kind == FixUpdate:
		return "", false
	case f.Verdict == model.VerdictPotential:
		return UnfixedBanner, true
	case f.Fix.Kind == FixNone:
		return UnfixedNoFix, true
	case f.Fix.Kind == FixSetting:
		return UnfixedSetting, true
	case f.Fix.Kind == FixSubscription:
		return UnfixedSubscription, true
	}
	return UnfixedNoData, true
}

// SettingFix is a setting that ends an exposure.
type SettingFix struct {
	DetectionID string `json:"detection_id"`
	Title       string `json:"title"`
	// Description is what the detection says about the mitigation.
	Description string `json:"description"`
	// Setting, File and SideEffect are the short texts of the design, such as
	// "LoginGraceTime 0" in "/etc/ssh/sshd_config". They are empty as long as
	// the detection has no such text. The page then shows the description.
	Setting    string `json:"setting,omitempty"`
	File       string `json:"file,omitempty"`
	SideEffect string `json:"side_effect,omitempty"`
	// Exposed is the number of findings that it would take the exposure from.
	Exposed int `json:"exposed"`
}

// Gone are findings that left the open list without a fix.
type Gone struct {
	Items []GoneFinding `json:"items"`
	// More is true when there are more than MaxGone.
	More bool `json:"more"`
}

// MaxGone is the most findings of Gone.
const MaxGone = 200

// GoneFinding is one of them.
type GoneFinding struct {
	Finding Finding   `json:"finding"`
	At      time.Time `json:"at"`
	// Why is SpanMachineRemoved, SpanRetired or a Resolution such as
	// "package_gone".
	Why SpanEnd `json:"why"`
}

// Highest returns the version that ends every finding of a group. ok is false
// when two of the versions cannot be compared.
func Highest(eco model.Ecosystem, versions []string, compare model.CompareFunc) (string, bool) {
	if len(versions) == 0 || compare == nil && len(versions) > 1 {
		return "", false
	}
	best := versions[0]
	for _, v := range versions[1:] {
		c, err := compare(eco.Scheme(), v, best)
		if err != nil {
			return "", false
		}
		if c > 0 {
			best = v
		}
	}
	return best, true
}

// FixSystem names the system of a fix for people: "Debian 12". It is "" for a
// product that no distribution ships.
func FixSystem(f Fix) string {
	names := map[string]string{"debian": "Debian", "ubuntu": "Ubuntu", "rhel": "RHEL", "rocky": "Rocky Linux", "almalinux": "AlmaLinux", "alpine": "Alpine", "centos": "CentOS", "ol": "Oracle Linux", "amzn": "Amazon Linux"}
	name, ok := names[f.Distro]
	if !ok {
		name = Visible(f.Distro, 40)
	}
	return strings.TrimSpace(name + " " + Visible(f.Release, 20))
}

// UpdateCommand is the command that installs the newest version of the given
// binary packages on a machine, for a person to copy (decision U18). It is
// made of names that the console knows the form of, and never of text from
// content. It is "" when a name looks odd or when the system is not known.
// Provaset never runs it.
func UpdateCommand(eco model.Ecosystem, distro, release string, packages []string) string {
	if len(packages) == 0 {
		return ""
	}
	for _, p := range packages {
		if !packageName(p) {
			return ""
		}
	}
	names := strings.Join(packages, " ")
	major, _, _ := strings.Cut(release, ".")
	switch eco {
	case model.EcosystemDeb:
		return "sudo apt-get update && sudo apt-get install --only-upgrade " + names
	case model.EcosystemRPM:
		if major == "7" {
			return "sudo yum update " + names
		}
		return "sudo dnf upgrade " + names
	case model.EcosystemAPK:
		return "apk upgrade " + names
	}
	return ""
}

// packageName accepts the names that dpkg, rpm and apk have: letters, digits
// and + . _ -, with a letter or a digit first. Nothing of that means anything
// to a shell.
func packageName(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		alnum := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
		if !alnum && (i == 0 || !strings.ContainsRune("+._-", rune(c))) {
			return false
		}
	}
	return true
}

// ReadCommand gives an account read access to one file, for a fact that could
// not be read. It is "" for a path that is not a plain absolute one.
func ReadCommand(account, path string) string {
	if !packageName(account) || !strings.HasPrefix(path, "/") || len(path) > 1024 || Visible(path, 0) != path {
		return ""
	}
	for _, c := range path {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("/._-+@", c)) {
			path = "'" + strings.ReplaceAll(path, "'", `'\''`) + "'"
			break
		}
	}
	return "sudo setfacl -m u:" + account + ":r " + path
}
