package demo

import (
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// Everything that keeps a console from saying that all is well, on the first machines
// that were checked: containers that no scan looks into, a machine of which nobody knows
// whether any run there, packages that nothing could be compared with, a release without
// support, a program with the old code, and a scan whose time is still to come. Together with a clock that ran ahead and two
// files of the content that are not in use as they were signed. No sample of the design
// has it, so it is an option.

func (w *World) leaveGaps() {
	var read []*machine
	for _, m := range w.machines {
		if m.Kind == core.AccessSSH && m.Enabled && core.TroubleOf(m.Machine) == core.TroubleNone {
			read = append(read, m)
		}
	}
	gaps := []func(m *machine){
		func(m *machine) {
			m.Containers = &model.Containers{Count: 12, Engines: []model.ContainerEngine{{Name: model.EngineDocker, Count: 11}, {Name: model.EngineLXC, Count: 1}}}
		},
		func(m *machine) {
			m.Containers = &model.Containers{Engines: []model.ContainerEngine{}, Unknown: "the account cannot see the processes of others (hidepid=2)"}
		},
		func(m *machine) {
			m.VersionState = core.VersionPartial
			m.Versions = &core.VersionCheck{State: core.VersionPartial, Platform: "debian 12", Files: []string{"rows/debian-12.jsonl.gz"}, NotCheckedN: 1, Reasons: []string{},
				NotChecked: []model.NotChecked{{Package: "php7.4", Reason: "php7.4 7.4.33-1+deb11u5 is a program that Debian 12 does not have, or not any more. Debian 11 is the last release before it with this program, and there is no data for that one. Its flaws are not known"}}}
		},
		func(m *machine) {
			m.EndOfSupport, m.VersionState = "2026-08-31", core.VersionPartial
			m.Versions = &core.VersionCheck{State: core.VersionPartial, EndOfSupport: "2026-08-31", Platform: "debian 11", Files: []string{"rows/debian-11.jsonl.gz"}, NotChecked: []model.NotChecked{}, Reasons: []string{}}
		},
		func(m *machine) { m.OldPrograms = []core.OldProgram{{Name: "sshd", Unit: "ssh.service"}} },
		func(m *machine) {
			m.LastScanAt, m.LastGoodScanAt = w.clockDoubt().Other, w.clockDoubt().Other
			m.Outdated = true
		},
	}
	for i, gap := range gaps { // a small estate has fewer machines, and then some gaps are missing
		if i < len(read) {
			gap(read[i])
		}
	}
	for _, s := range w.scans {
		for i := range s.targets {
			if m := w.machineAt[s.targets[i].Machine.ID]; m != nil && s.targets[i].State == core.TargetCompleted {
				s.targets[i].Containers, s.targets[i].VersionState = m.Containers, m.VersionState
			}
		}
	}
}

// clockDoubt is what a page says about the clock of the server.
func (w *World) clockDoubt() core.ClockDoubt {
	if !w.opts.Gaps {
		return core.ClockDoubt{}
	}
	return core.ClockDoubt{Now: w.now(), Other: w.now().Add(25*24*time.Hour + 3*time.Hour)}
}

// badFiles are the feeds of the content with a file that could not be used.
func (w *World) badFiles() []core.FeedStatus {
	if !w.opts.Gaps {
		return nil
	}
	return []core.FeedStatus{{Feed: "debian-security-tracker", Kinds: []model.BundleKind{model.BundleRows}, URL: "https://security-tracker.debian.org/tracker/data/json", Licence: "MIT", ApprovedBy: []string{}, Platforms: []string{"debian 12", "debian 13"}, Files: 3, Old: 1, Missing: 1, Problems: []string{
		"rows/debian-11.jsonl.gz cannot be used, and there is no older copy: size mismatch: the file is 18 bytes, the index says 311",
		"rows/debian-12.jsonl.gz is an older copy, because the newer file was refused: sha256 mismatch"}}}
}

// feeds are the other publishers, in the form in which a real release has them: the lists about
// attacks are feeds like those with versions, the address is that of one flaw, and a feed can have
// a text about itself among its problems, which is about no file.
func (w *World) feeds(attacks []model.BundleInfo) []core.FeedStatus {
	out := []core.FeedStatus{}
	if w.opts.Size == Large {
		whole := []string{"it names only flaws that an update repairs. A machine can have flaws without an update, and no list here has them"}
		for _, x := range []struct {
			feed, url, licence string
			problems           []string
		}{
			{"ubuntu-osv", "https://ubuntu.com/security/{id}", "CC-BY-SA-4.0, attribution: Canonical Ltd", []string{}},
			{"redhat-csaf-vex", "https://access.redhat.com/security/cve/{id}", "CC-BY-4.0, attribution: Red Hat, Inc.", []string{}},
			{"msrc-cvrf", "https://www.cve.org/CVERecord?id={id}", "Microsoft, terms of learn.microsoft.com", []string{}},
			{"maker-apple", "https://sofafeed.macadmins.io/v2/macos_data_feed.json", "Apache-2.0 for the project only", []string{}},
			{"suse-oval-updates", "https://www.suse.com/security/cve/{id}/", "CC-BY-4.0, attribution: SUSE LLC", whole},
		} {
			out = append(out, core.FeedStatus{Feed: x.feed, Kinds: []model.BundleKind{model.BundleRows}, URL: x.url, Licence: x.licence, Oldest: feedsRead, Newest: feedsRead, ApprovedBy: []string{"R. Lindqvist"}, Platforms: []string{}, Files: 2, Problems: x.problems})
		}
	}
	for _, b := range attacks {
		out = append(out, core.FeedStatus{Feed: b.Feed, Kinds: []model.BundleKind{b.Kind}, URL: b.URL, Licence: b.Licence, Oldest: b.FeedTime, Newest: b.FeedTime, ApprovedBy: []string{}, Platforms: []string{}, Files: 1, Problems: []string{}})
	}
	return out
}
