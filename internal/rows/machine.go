package rows

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"provaset/internal/model"
)

// machineFeed names the rows that come from the package manager of the target
// itself (model.AdvisoriesFact), and machinePath their file, which does not exist.
const (
	machineFeed = "advisories-of-the-machine"
	machinePath = "advisories of the machine"
)

// Texts about these rows.
const reviewMachine = "answer of the package manager of the machine, no feed of Provaset"

// oldAdvisories is the age from which a report says how old the list is that a
// machine has. Every repository in use gets advisories each week.
const oldAdvisories = 30 * 24 * time.Hour

// On returns the data to use for one target: d itself, or d with the advisories of
// the machine as rows. The rows of a feed go first. now is the time of the scan.
func (d *Data) On(facts *model.Facts, now time.Time) *Data {
	if facts == nil || facts.OS == nil || facts.Pkg == nil || !model.AsksItself(facts.OS.ID) || d.Covers(facts.OS) {
		return d
	}
	out := Data{}
	if d != nil {
		out = *d
	}
	about := &aboutMachine{}
	out.machine = about
	if facts.Advisories == nil {
		why := "nobody asked it"
		for _, u := range facts.Unknown {
			if u.Path == model.UnknownAdvisories {
				why = u.Reason
			}
		}
		about.notes = append(about.notes, "there is no version data for "+platform(facts.OS)+", and the package manager of the machine has no answer: "+why)
		return &out
	}
	about.notes = notesOn(facts, now)
	text, entry := machineRows(facts)
	if entry.Records == 0 {
		return &out
	}
	file, err := Parse(entry, text)
	if err != nil {
		about.notes = append(about.notes, "the advisories of the machine could not be used: "+clip(err.Error(), 300))
		return &out
	}
	t := &table{Loaded: &Loaded{Entry: entry, File: file, Status: model.BundleCurrent}, skipped: map[string]string{}}
	out.tables = append([]*table{t}, out.tables...)
	out.byDistro = maps.Clone(out.byDistro)
	if out.byDistro == nil {
		out.byDistro = map[string][]*table{}
	}
	out.byDistro[facts.OS.ID] = append(slices.Clone(out.byDistro[facts.OS.ID]), t)
	sortReleases(out.byDistro[facts.OS.ID])
	own := map[string]struct{}{}
	maps.Copy(own, out.binaries[facts.OS.ID])
	for _, lines := range file.packages {
		if lines[0].binary {
			own[lines[0].name] = struct{}{}
		}
	}
	if out.binaries = maps.Clone(out.binaries); out.binaries == nil {
		out.binaries = map[string]map[string]struct{}{}
	}
	out.binaries[facts.OS.ID] = own
	return &out
}

// aboutMachine says what a reader has to know about the advisories of a machine.
type aboutMachine struct{ notes []string }

// notesOn says what is in the list of a machine and what cannot be in it.
func notesOn(facts *model.Facts, now time.Time) []string {
	a := facts.Advisories
	var ids []string
	var oldest time.Time
	for _, r := range a.Repos {
		ids = append(ids, r.ID)
		if !r.Time.IsZero() && (oldest.IsZero() || r.Time.Before(oldest)) {
			oldest = r.Time
		}
	}
	const most = 8
	names := strings.Join(ids[:min(len(ids), most)], ", ")
	if len(ids) > most {
		names += fmt.Sprintf(" and %d more", len(ids)-most)
	}
	out := []string{"there is no version data for " + platform(facts.OS) + ". The package manager of the machine answered, from the advisories of its repositories (" + names +
		"). It knows the flaws that an update repairs, and none that is still open"}
	switch {
	case oldest.IsZero():
		out = append(out, "nobody can say how old these advisories are")
	case now.Sub(oldest) > oldAdvisories:
		out = append(out, "a part of these advisories is from "+oldest.UTC().Format(time.DateOnly)+". What was repaired after that is missing. The machine has to load the lists of its repositories again")
	}
	if a.Pinned != "" {
		out = append(out, "the repositories of this machine are held at the release "+a.Pinned+". What a later release repairs is not in the answer")
	}
	if len(a.Missing) > 0 {
		out = append(out, "the machine has no copy of these repositories, although they are switched on: "+strings.Join(a.Missing[:min(len(a.Missing), most)], ", "))
	}
	return out
}

// machineRows writes the advisories of a machine as a rows file, so that they go
// through the same checks as one of a feed.
func machineRows(facts *model.Facts) ([]byte, model.Bundle) {
	type line struct {
		Package string              `json:"package"`
		Module  string              `json:"module,omitempty"`
		Kind    model.PackageKind   `json:"package_kind"`
		Fixed   map[string][]string `json:"fixed"`
	}
	var lines []line
	var newest time.Time
	for _, r := range facts.Advisories.Repos {
		if r.Time.After(newest) {
			newest = r.Time
		}
	}
	if newest.IsZero() {
		newest = time.Unix(0, 0)
	}
	for _, p := range facts.Advisories.Packages {
		l := line{Package: p.Name, Module: p.Module, Kind: model.PackageBinary, Fixed: map[string][]string{}}
		for version, ids := range p.Fixed {
			short := make([]string, 0, len(ids))
			for _, id := range ids {
				short = append(short, strings.TrimPrefix(id, "CVE-"))
			}
			slices.Sort(short)
			l.Fixed[version] = slices.Compact(short)
		}
		if len(l.Fixed) > 0 {
			lines = append(lines, l)
		}
	}
	slices.SortFunc(lines, func(a, b line) int {
		return cmp.Or(strings.Compare(a.Package, b.Package), strings.Compare(a.Module, b.Module))
	})
	no := false
	e := model.Bundle{Kind: model.BundleRows, Path: machinePath, Distro: facts.OS.ID, Release: facts.OS.VersionID, Complete: &no, Records: len(lines),
		Feed: machineFeed, FeedTime: newest.UTC(), URL: "https://www.cve.org/CVERecord?id={id}", Licence: "read on the machine, not part of the content"}
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(map[string]any{"kind": "rows", "schema_version": formatVersion, "distro": e.Distro, "release": e.Release, "ecosystem": model.EcosystemRPM,
		"package_kind": model.PackageSource, "feed": e.Feed, "feed_time": e.FeedTime, "url": e.URL, "licence": e.Licence})
	for _, l := range lines {
		_ = enc.Encode(l)
	}
	return out.Bytes(), e
}
