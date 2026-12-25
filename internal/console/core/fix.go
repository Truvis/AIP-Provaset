package core

import (
	"encoding/base64"
	"slices"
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
	// FixRelease: the distribution publishes no fixes for the release any
	// more. Only another release ends the finding.
	FixRelease FixKind = "release"
	// FixUnknown: nobody can say yet. That is so for banners of web servers,
	// for platforms without rows, and for flaws about which a feed has no
	// answer. Only the last kind names a package.
	FixUnknown FixKind = "unknown"
)

// FixKinds returns every kind in the order a page lists them.
func FixKinds() []FixKind {
	return []FixKind{FixUpdate, FixSetting, FixSubscription, FixRelease, FixNone, FixUnknown}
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

// Kernel reports whether the update is one of the kernel, which counts only
// after a restart.
func (f Fix) Kernel() bool {
	switch f.Ecosystem {
	case model.EcosystemDeb:
		return f.Package == "linux" || strings.HasPrefix(f.Package, "linux-")
	case model.EcosystemRPM:
		return strings.HasPrefix(f.Package, "kernel")
	case model.EcosystemAPK:
		return strings.HasPrefix(f.Package, "linux-")
	}
	return false
}

// FixOf reads the Fix from a scanner result: the first value of EndOf.
func FixOf(f *model.Finding, setting bool) Fix {
	fix, _, _, _ := EndOf(f, setting)
	return fix
}

// EndOf reads from a scanner result what ends the finding, with the installed
// package that it is about, its version and the fixed one. setting says that
// the detection names a setting that ends the exposure.
//
// One flaw can sit in several packages, and the finding stays until the last
// one is fixed. So the package that is hardest to fix stands for it: one
// without a fix before one whose fix needs a subscription, and that before an
// ordinary update. Otherwise the list of updates would promise to close
// findings that it does not close. When two ordinary updates are needed, the
// first one stands for the finding, and after it the second.
func EndOf(f *model.Finding, setting bool) (fix Fix, pkg, installed, fixed string) {
	if f == nil {
		return Fix{Kind: FixUnknown}, "", "", ""
	}
	pkg, installed, fixed = f.Package, f.InstalledVersion, f.FixedVersion
	row := f.MatchedRow
	if row == nil {
		fix.Kind = FixUnknown
		if f.Origin != nil && f.Origin.Row != nil {
			row = f.Origin.Row
			fix = Fix{Kind: FixUnknown, Ecosystem: row.Ecosystem, Distro: row.Distro, Release: row.Release, Package: row.Package}
		}
		if f.Kind == model.FindingPlatform {
			fix.Kind = FixRelease
		}
		return fix, pkg, installed, fixed
	}
	fix = Fix{Kind: FixNone, Ecosystem: row.Ecosystem, Distro: row.Distro, Release: row.Release, Package: row.Package}
	if row.Fixed != "" {
		fix.Kind = FixUpdate
	}
	hard := func(k FixKind) int { return slices.Index([]FixKind{FixUpdate, FixSubscription, FixNone}, k) }
	for i, a := range f.Affected {
		kind := FixUpdate
		switch {
		case a.FixedVersion == "":
			kind = FixNone
		case a.Subscription != "":
			kind = FixSubscription
		}
		switch {
		case i == 0:
			fix.Kind = kind
		case hard(kind) > hard(fix.Kind):
			fix.Kind, fix.Package = kind, a.Source
			if a.Ecosystem != "" {
				fix.Ecosystem = a.Ecosystem
			}
			pkg, installed, fixed = a.Package, a.InstalledVersion, a.FixedVersion
		}
	}
	if fix.Kind == FixNone && setting {
		fix.Kind = FixSetting
	}
	return fix, pkg, installed, fixed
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
	// Installed are the installed binary packages that are built from Package
	// on its machines, for the command that updates them. Only Findings.Fix
	// sets it. Empty when it is not known, and no command is then shown.
	Installed []string `json:"installed,omitempty"`
}

// Platform is the release that a fix is for, "debian 12". It is "" for a
// product that no distribution ships and for a finding without a version row.
func (f Fix) Platform() string { return strings.TrimSpace(f.Distro + " " + f.Release) }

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
