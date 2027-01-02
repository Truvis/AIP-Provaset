package report

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/store"
	"provaset/internal/model"
	"provaset/internal/vercmp"
)

// The sample: an invented company with machines, people and dates that do not
// exist. The seven detections are those of the repository. Everything goes
// through the store, so the reports read what the console would have stored.

var (
	ctx       = context.Background()
	sampleNow = time.Date(2026, 12, 25, 7, 0, 0, 0, time.UTC)
	hale      = core.Actor{Kind: core.KindUser, ID: "hale-id", Name: "jhale", DisplayName: "J. Hale"}
	okafor    = core.Actor{Kind: core.KindUser, ID: "okafor-id", Name: "mokafor", DisplayName: "M. Okafor"}
)

const day = 24 * time.Hour

// estate describes how large a sample is.
type estate struct {
	machines int
	days     int // days of history
	feed     int // findings from version data on each machine
}

type sample struct {
	store    *store.Store
	machines []core.Machine
	content  *fakeContent
	scans    []core.Scan
}

type release struct {
	os, distro, version string
	eco                 model.Ecosystem
}

var releases = []release{
	{"Debian GNU/Linux 12 (bookworm)", "debian", "12", model.EcosystemDeb},
	{"Ubuntu 22.04.5 LTS", "ubuntu", "22.04", model.EcosystemDeb},
	{"Ubuntu 24.04.1 LTS", "ubuntu", "24.04", model.EcosystemDeb},
	{"Red Hat Enterprise Linux 9.4 (Plow)", "rhel", "9", model.EcosystemRPM},
	{"Debian GNU/Linux 11 (bullseye)", "debian", "11", model.EcosystemDeb},
	{"Alpine Linux v3.19", "alpine", "3.19", model.EcosystemAPK},
}

// feedPackages are packages with an invented flaw. The versions of a release
// look like those that its distribution gives.
var feedPackages = []struct{ name, title string }{
	{"libxml2", "Out-of-bounds read when parsing a crafted document"},
	{"curl", "Cookies are sent to the wrong host after a redirect"},
	{"git", "Commands from a repository run when it is cloned"},
	{"expat", "Integer overflow in the handling of namespaces"},
	{"krb5", "A crafted ticket request ends the key service"},
	{"python3", "Header injection in the mail package"},
	{"systemd", "Resolver accepts records without a signature"},
	{"vim", "Heap overflow when a crafted file is opened"},
	{"gnutls", "Timing of a decryption tells about the key"},
	{"perl", "The other side is not checked for downloads"},
	{"tiff", "Division by zero in a conversion tool"},
	{"busybox", "Use after free in awk"},
}

// feedVersions has the name, the installed and the fixed version of a package
// in a release. A release that lacks one does not have the package.
var feedVersions = map[string]map[string][3]string{
	"debian 12": {
		"libxml2": {"libxml2", "2.9.14+dfsg-1.3~deb12u1", "2.9.14+dfsg-1.3~deb12u4"}, "curl": {"curl", "7.88.1-10+deb12u6", "7.88.1-10+deb12u12"}, "git": {"git", "1:2.39.2-1.1", "1:2.39.5-0+deb12u3"},
		"expat": {"expat", "2.5.0-1", "2.5.0-1+deb12u2"}, "krb5": {"krb5", "1.20.1-2+deb12u1", "1.20.1-2+deb12u3"}, "python3": {"python3.11", "3.11.2-6", "3.11.2-6+deb12u6"}, "systemd": {"systemd", "252.22-1~deb12u1", "252.38-1~deb12u1"},
		"vim": {"vim", "2:9.0.1378-2", "2:9.0.1378-2+deb12u2"}, "gnutls": {"gnutls28", "3.7.9-2+deb12u2", "3.7.9-2+deb12u5"}, "perl": {"perl", "5.36.0-7+deb12u1", "5.36.0-7+deb12u3"}, "tiff": {"tiff", "4.5.0-6+deb12u1", ""}, "busybox": {"busybox", "1:1.35.0-4", ""},
	},
	"debian 11": {
		"libxml2": {"libxml2", "2.9.10+dfsg-6.7+deb11u4", "2.9.10+dfsg-6.7+deb11u8"}, "curl": {"curl", "7.74.0-1.3+deb11u11", "7.74.0-1.3+deb11u15"}, "git": {"git", "1:2.30.2-1+deb11u2", "1:2.30.2-1+deb11u5"},
		"expat": {"expat", "2.2.10-2+deb11u5", "2.2.10-2+deb11u7"}, "krb5": {"krb5", "1.18.3-6+deb11u4", "1.18.3-6+deb11u7"}, "python3": {"python3.9", "3.9.2-1", "3.9.2-1+deb11u3"}, "systemd": {"systemd", "247.3-7+deb11u5", "247.3-7+deb11u7"},
		"vim": {"vim", "2:8.2.2434-3+deb11u1", "2:8.2.2434-3+deb11u3"}, "gnutls": {"gnutls28", "3.7.1-5+deb11u5", "3.7.1-5+deb11u8"}, "perl": {"perl", "5.32.1-4+deb11u3", "5.32.1-4+deb11u5"}, "tiff": {"tiff", "4.2.0-1+deb11u5", ""}, "busybox": {"busybox", "1:1.30.1-6+b3", ""},
	},
	"ubuntu 22.04": {
		"libxml2": {"libxml2", "2.9.13+dfsg-1ubuntu0.4", "2.9.13+dfsg-1ubuntu0.9"}, "curl": {"curl", "7.81.0-1ubuntu1.15", "7.81.0-1ubuntu1.21"}, "git": {"git", "1:2.34.1-1ubuntu1.10", "1:2.34.1-1ubuntu1.15"},
		"expat": {"expat", "2.4.7-1ubuntu0.3", "2.4.7-1ubuntu0.7"}, "krb5": {"krb5", "1.19.2-2ubuntu0.3", "1.19.2-2ubuntu0.8"}, "python3": {"python3.10", "3.10.12-1~22.04.5", "3.10.12-1~22.04.12"}, "systemd": {"systemd", "249.11-0ubuntu3.12", "249.11-0ubuntu3.17"},
		"vim": {"vim", "2:8.2.3995-1ubuntu2.16", "2:8.2.3995-1ubuntu2.25"}, "gnutls": {"gnutls28", "3.7.3-4ubuntu1.5", "3.7.3-4ubuntu1.8"}, "perl": {"perl", "5.34.0-3ubuntu1.3", "5.34.0-3ubuntu1.6"}, "tiff": {"tiff", "4.3.0-6ubuntu0.10", ""}, "busybox": {"busybox", "1:1.30.1-7ubuntu3.1", ""},
	},
	"ubuntu 24.04": {
		"libxml2": {"libxml2", "2.9.14+dfsg-1.3ubuntu3.1", "2.9.14+dfsg-1.3ubuntu3.5"}, "curl": {"curl", "8.5.0-2ubuntu10.4", "8.5.0-2ubuntu10.7"}, "git": {"git", "1:2.43.0-1ubuntu7.1", "1:2.43.0-1ubuntu7.4"},
		"expat": {"expat", "2.6.1-2ubuntu0.1", "2.6.1-2ubuntu0.4"}, "krb5": {"krb5", "1.20.1-6ubuntu2.1", "1.20.1-6ubuntu2.6"}, "python3": {"python3.12", "3.12.3-1ubuntu0.1", "3.12.3-1ubuntu0.9"}, "systemd": {"systemd", "255.4-1ubuntu8.4", "255.4-1ubuntu8.11"},
		"vim": {"vim", "2:9.1.0016-1ubuntu7.3", "2:9.1.0016-1ubuntu7.10"}, "gnutls": {"gnutls28", "3.8.3-1.1ubuntu3.1", "3.8.3-1.1ubuntu3.5"}, "perl": {"perl", "5.38.2-3.2build2", "5.38.2-3.2ubuntu0.3"}, "tiff": {"tiff", "4.5.1+git230720-4ubuntu2.2", ""}, "busybox": {"busybox", "1:1.36.1-6ubuntu3.1", ""},
	},
	"rhel 9": {
		"libxml2": {"libxml2", "2.9.13-6.el9_4", "2.9.13-12.el9_6"}, "curl": {"curl", "7.76.1-29.el9_4", "7.76.1-31.el9_6.2"}, "git": {"git", "2.43.5-1.el9_4", "2.47.3-1.el9_6"}, "expat": {"expat", "2.5.0-2.el9_4", "2.5.0-5.el9_6"},
		"krb5": {"krb5", "1.21.1-2.el9_4", "1.21.1-8.el9_6"}, "python3": {"python3.9", "3.9.18-3.el9_4.5", "3.9.21-2.el9_6.2"}, "systemd": {"systemd", "252-32.el9_4.7", "252-51.el9_6.2"}, "vim": {"vim", "2:8.2.2637-20.el9_1", "2:8.2.2637-22.el9_6"},
		"gnutls": {"gnutls", "3.8.3-4.el9_4", "3.8.3-6.el9_6.2"}, "perl": {"perl", "4:5.32.1-481.el9", "4:5.32.1-481.1.el9_6"}, "tiff": {"libtiff", "4.4.0-12.el9_4.1", ""},
	},
	"alpine 3.19": {
		"libxml2": {"libxml2", "2.11.7-r0", "2.11.8-r3"}, "curl": {"curl", "8.5.0-r0", "8.14.1-r2"}, "git": {"git", "2.43.0-r0", "2.43.7-r0"}, "expat": {"expat", "2.6.2-r0", "2.7.0-r0"}, "krb5": {"krb5", "1.20.2-r0", "1.20.2-r1"},
		"python3": {"python3", "3.11.8-r0", "3.11.13-r0"}, "gnutls": {"gnutls", "3.8.3-r0", "3.8.8-r0"}, "perl": {"perl", "5.38.2-r0", "5.38.5-r0"}, "tiff": {"tiff", "4.6.0t-r0", ""}, "busybox": {"busybox", "1.36.1-r15", "1.36.1-r20"},
	},
}

func names(n int) (out [][3]string) { // name, owner, tag
	fixed := [][3]string{
		{"payments-ledger-reconciliation-worker-03.eu-central-1.prod.corp.example.internal", "Payments", "payments"},
		{"бухгалтерия-01.example.internal", "Workplace", "office"}, {"東京-app-02", "Web", "web"}, {"\u05e9\u05e8\u05ea-\u05d3\u05d5\u05d0\u05e8", "Platform", "platform"},
		{"\u0643\u0627\u0634\u064a\u0631-03", "Stores", "stores"}, {"legacy-billing-01", "", "legacy"}, {"legacy-billing-02", "", "legacy"},
	}
	groups := []struct {
		pattern, owner, tag string
		share               int
	}{{"k8s-node-a-%02d", "Containers", "containers", 19}, {"web-%02d", "Web", "web", 17}, {"pos-aarhus-%02d", "Stores", "stores", 17}, {"db-shard-%02d", "Data", "database", 12},
		{"platform-%02d", "Platform", "platform", 19}, {"payments-api-%02d", "Payments", "payments", 7}, {"desk-ops-%02d", "Workplace", "office", 6}, {"build-runner-%02d", "", "build", 3}}
	if n <= 3 {
		return [][3]string{{"web-01", "Web", "web"}, {"db-01", "Data", "database"}, {"backup-01", "", "office"}}[:n]
	}
	out = append(out, fixed[:min(len(fixed), n/6)]...)
	next, owed := make([]int, len(groups)), make([]int, len(groups))
	for len(out) < n {
		// The group that is furthest behind its share gets the next machine.
		for i, g := range groups {
			owed[i] += g.share
		}
		i := slices.Index(owed, slices.Max(owed))
		owed[i] -= 100
		next[i]++
		out = append(out, [3]string{fmt.Sprintf(groups[i].pattern, next[i]), groups[i].owner, groups[i].tag})
	}
	return out
}

func newSample(t testing.TB, e estate) *sample { return newSampleOf(t, e, readContent(t)) }

func newSampleOf(t testing.TB, e estate, content *fakeContent) *sample {
	t.Helper()
	s := &sample{content: content}
	var err error
	s.store, err = store.Open(ctx, filepath.Join(t.TempDir(), "console.db"), store.Options{Now: func() time.Time { return sampleNow }, Compare: vercmp.Compare})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.store.Close() })
	if e.machines == 0 {
		return s
	}
	start := sampleNow.Add(-time.Duration(e.days) * day)
	policy := core.TargetPolicy{Version: 1, Rules: core.SuggestedTargets(), ValidFrom: start.Add(3 * day), SetBy: okafor}
	s.do(t, func(tx core.Tx) error { _, _, err := tx.InsertTargetPolicy(ctx, policy); return err })

	for i, n := range names(e.machines) {
		rel := releases[[]int{0, 0, 1, 3, 2, 4, 1, 5, 0, 3}[i%10]]
		m := core.Machine{ID: core.NewID(), Name: n[0], Kind: core.AccessSSH, Target: fmt.Sprintf("ssh://scanaccount@10.%d.%d.%d:22", 10+i/250, i%250, 11), Tags: []string{n[2], "prod"}, Enabled: true, HostKey: core.HostKeyApproved,
			Owner: n[1], OS: rel.os, Importance: map[string]core.Importance{"Payments": core.ImportanceHigh, "Data": core.ImportanceHigh, "Workplace": core.ImportanceLow}[n[1]], Internet: core.ReachUnknown,
			CreatedBy: okafor, CreatedAt: start}
		if m.Importance == "" {
			m.Importance = core.ImportanceNormal
		}
		if i%23 == 11 {
			m.CreatedAt = sampleNow.Add(-20 * day)
		}
		s.machines = append(s.machines, m)
	}
	// Three of a hundred have a problem now, each kind with its own cause.
	for i := range s.machines {
		m := &s.machines[i]
		m.LastScanAt, m.LastGoodScanAt = sampleNow.Add(-2*time.Hour), sampleNow.Add(-2*time.Hour)
		m.Access = core.AccessState{Level: core.AccessFull, Facts: []string{"os", "pkg", "sshd", "unit"}, Since: m.CreatedAt}
		if e.machines < 10 {
			if i == 2 {
				bad(m, core.ErrorUnreachable, 3)
			}
			continue
		}
		switch {
		case i%34 == 6:
			bad(m, core.ErrorLogin, 5)
		case i%43 == 7:
			bad(m, core.ErrorUnreachable, 2)
		case i%125 == 9:
			bad(m, core.ErrorHostKey, 9)
			m.HostKey = core.HostKeyChanged
		case i%90 == 12:
			m.LastScanAt, m.LastGoodScanAt, m.LastError, m.HostKey, m.OS = time.Time{}, time.Time{}, "", core.HostKeyWaiting, ""
			m.CreatedAt = sampleNow.Add(-3 * day)
			m.Access = core.AccessState{}
		case i%60 == 13:
			m.Access.Level, m.Access.Unknown, m.Access.Lost, m.Access.Since = core.AccessReduced, []string{"kv./etc/cups/cups-browsed.conf", "sshd"}, []string{"kv./etc/cups/cups-browsed.conf"}, sampleNow.Add(-26*day)
		}
	}
	s.do(t, func(tx core.Tx) error {
		for _, m := range s.machines {
			if err := tx.InsertMachine(ctx, m); err != nil {
				return err
			}
			if err := tx.SetAccess(ctx, m.ID, m.Access); err != nil {
				return err
			}
		}
		return nil
	})
	s.addScans(t, e)
	s.addFindings(t, e, &policy)
	s.addExceptions(t)
	s.addDiscovery(t)
	return s
}

func bad(m *core.Machine, kind core.ErrorKind, days int) {
	m.LastGoodScanAt = sampleNow.Add(-time.Duration(days)*day - 2*time.Hour)
	m.LastError = "ssh: account scanaccount: " + string(kind)
	m.Access.Level, m.Access.ErrorKind, m.Access.Since = core.AccessNone, kind, m.LastGoodScanAt.Add(day)
}

func (s *sample) do(t testing.TB, f func(tx core.Tx) error) {
	t.Helper()
	if err := s.store.Update(ctx, f); err != nil {
		t.Fatal(err)
	}
}

func (s *sample) addScans(t testing.TB, e estate) {
	t.Helper()
	rnd := rand.New(rand.NewPCG(7, 7))
	s.do(t, func(tx core.Tx) error {
		for d := e.days - 1; d >= 0; d-- {
			at := sampleNow.Add(-time.Duration(d)*day - 2*time.Hour)
			version := int64(40)
			if d < 40 {
				version = 41
			}
			if d < 6 {
				version = 42
			}
			scan := core.Scan{ID: core.NewID(), Trigger: core.TriggerSchedule, RequestedBy: core.Actor{Kind: core.KindSystem, ID: "scheduler", Name: "scheduler"}, State: core.ScanCompleted, ContentVersion: version,
				CreatedAt: at.Add(-20 * time.Minute), StartedAt: at.Add(-19 * time.Minute), FinishedAt: at}
			var targets []core.ScanTarget
			for _, m := range s.machines {
				if m.CreatedAt.After(at) || m.LastGoodScanAt.IsZero() {
					continue
				}
				x := core.ScanTarget{Machine: m.Ref(), Target: m.Target, State: core.TargetCompleted, Access: core.AccessFull, Facts: m.Access.Facts, Evaluated: 7, StartedAt: at.Add(-time.Minute), FinishedAt: at}
				if m.Access.Level == core.AccessReduced && !at.Before(m.Access.Since) {
					x.Access, x.Unknown, x.Lost, x.UnknownFacts = core.AccessReduced, m.Access.Unknown, m.Access.Lost, len(m.Access.Unknown)
				}
				if at.After(m.LastGoodScanAt) || rnd.IntN(150) == 0 && d > 10 {
					x.State, x.ErrorKind, x.Error, x.Access, x.Evaluated = core.TargetFailed, cmp.Or(m.Access.ErrorKind, core.ErrorUnreachable), "ssh: account scanaccount: failed", core.AccessNone, 0
					scan.State = core.ScanCompletedWithErrors
					scan.MachinesFailed++
				}
				targets = append(targets, x)
			}
			if len(targets) == 0 {
				continue
			}
			if err := tx.InsertScan(ctx, scan, targets); err != nil {
				return err
			}
			s.scans = append(s.scans, scan)
		}
		return nil
	})
}

// scanAt is the first scan at or after a moment.
func (s *sample) scanAt(at time.Time) core.Scan {
	for _, x := range s.scans {
		if !x.FinishedAt.Before(at) {
			return x
		}
	}
	return s.scans[len(s.scans)-1]
}

// life writes the history of one finding.
type life struct {
	s      *sample
	m      core.Machine
	f      core.Finding
	policy *core.TargetPolicy
	events []core.FindingEvent
	result *model.Finding
}

func (l *life) event(at time.Time, kind core.EventKind, cause core.Cause, before *core.FindingSnapshot, reason string) {
	scan := l.s.scanAt(at)
	l.f.LastScanID = scan.ID
	l.events = append(l.events, core.FindingEvent{FindingID: l.f.ID, At: at, Kind: kind, Cause: cause, ScanID: scan.ID, ContentVersion: scan.ContentVersion, Before: before, After: l.f.Snapshot(at), Reason: reason})
}

func (l *life) open(at time.Time, cause core.Cause) {
	reason := ""
	if at.Sub(l.m.CreatedAt) < 2*day {
		reason = core.ReasonFirstScan
	}
	l.f.State, l.f.FirstSeenAt, l.f.OpenedAt, l.f.LastSeenAt = core.FindingOpen, at, at, l.m.LastGoodScanAt
	l.policy.SetDue(&l.f, l.m, at)
	l.event(at, core.EventOpened, cause, nil, reason)
}

func (l *life) resolve(at time.Time, version string, why core.Resolution) {
	before := l.f.Snapshot(at)
	l.f.State, l.f.ClosedAt, l.f.Resolution, l.f.LastSeenAt = core.FindingResolved, at, why, at.Add(-day)
	old := l.f.InstalledVersion
	l.f.InstalledVersion = version
	l.event(at, core.EventResolved, core.CauseMachine, &before, string(why))
	l.f.InstalledVersion = old
}

func (l *life) reopen(at time.Time) {
	before := l.f.Snapshot(at)
	l.f.State, l.f.OpenedAt, l.f.ClosedAt, l.f.Resolution, l.f.LastSeenAt = core.FindingOpen, at, time.Time{}, "", l.m.LastGoodScanAt
	l.f.Reopened++
	l.f.DueAt, l.f.DueDays, l.f.DueRule = time.Time{}, 0, ""
	l.policy.SetDue(&l.f, l.m, at)
	l.event(at, core.EventReopened, core.CauseMachine, &before, "")
}

func (l *life) change(at time.Time, cause core.Cause, f func(f *core.Finding)) {
	before := l.f.Snapshot(at)
	f(&l.f)
	l.event(at, core.EventChanged, cause, &before, "")
}

// now changes the verdict and the values that the last scan read.
func (l *life) now(v model.Verdict) func(f *core.Finding) {
	return func(f *core.Finding) {
		decide(l.result, v)
		f.Verdict, f.Basis, f.MissingFacts = v, l.result.Basis, l.result.MissingFacts
	}
}

func (s *sample) life(m core.Machine, r *model.Finding, origin core.Origin, policy *core.TargetPolicy) *life {
	f := core.Finding{ID: core.NewID(), Machine: m.Ref(), DetectionID: r.ID, Title: r.Title, State: core.FindingOpen, Verdict: r.Verdict, Origin: origin, Basis: r.Basis, Severity: r.Severity.Label, Priority: r.Priority, Tier: r.Tier,
		Reviewed: r.Reviewed, Unread: r.Unread(), KEV: r.KEV, Package: r.Package, InstalledVersion: r.InstalledVersion, FixedVersion: r.FixedVersion, Fix: core.FixOf(r, false), Work: core.Work{State: core.WorkNone}, MissingFacts: r.MissingFacts}
	if origin == core.OriginFeed {
		f.ApprovedBy = "R. Lindqvist"
	}
	return &life{s: s, m: m, f: f, policy: policy, result: r}
}

func (s *sample) addFindings(t testing.TB, e estate, policy *core.TargetPolicy) {
	t.Helper()
	rnd := rand.New(rand.NewPCG(1, uint64(e.machines)))
	start := sampleNow.Add(-time.Duration(e.days) * day)
	for i, m := range s.machines {
		if m.LastGoodScanAt.IsZero() {
			continue
		}
		var rel release
		for _, r := range releases {
			if r.os == m.OS {
				rel = r
			}
		}
		var lives []*life
		sick := func(l *life, n int) {
			// Scans run once a day, so what they see begins and ends then.
			age := rnd.IntN(e.days)
			opened := sampleNow.Add(-time.Duration(age)*day - 2*time.Hour)
			if opened.Before(m.CreatedAt) || rnd.IntN(5) == 0 {
				opened = m.CreatedAt.Add(day)
			}
			if !opened.Before(m.LastGoodScanAt) {
				opened = m.LastGoodScanAt.Add(-3 * day)
			}
			cause := core.CauseMachine
			if l.f.DetectionID == "CVE-2024-47176" { // it came with content 41
				opened, cause = sampleNow.Add(-39*day-2*time.Hour), core.CauseContent
			}
			if opened.Before(m.CreatedAt) {
				opened, cause = m.CreatedAt.Add(day), core.CauseMachine
			}
			l.open(opened, cause)
			days := func(n int) time.Time { return opened.Add(time.Duration(n) * day) }
			end := days(2 + int(math.Pow(rnd.Float64(), 1.6)*80))
			switch {
			case rnd.IntN(100) < 72 && end.Before(m.LastGoodScanAt):
				why, to := core.ResolvedFixedVersion, l.f.FixedVersion
				if to == "" || rnd.IntN(25) == 0 {
					why, to = core.ResolvedPackageGone, ""
				}
				l.resolve(end, to, why)
				if back := end.Add(6 * day); rnd.IntN(12) == 0 && back.Before(m.LastGoodScanAt) {
					l.reopen(back)
				}
			case rnd.IntN(12) == 0 && days(9).Before(m.LastGoodScanAt) && l.f.Verdict == model.VerdictAffectedNotExposed:
				l.change(days(9), core.CauseMachine, l.now(model.VerdictExposed))
			case m.Access.Level == core.AccessReduced && l.f.Verdict == model.VerdictAffectedNotExposed && m.Access.Since.After(opened):
				l.change(m.Access.Since.Add(time.Hour), core.CauseAccess, l.now(model.VerdictAffectedExposureUnknown))
			}
			lives = append(lives, l)
			_ = n
		}
		for n, det := range s.content.detections {
			if e.machines > 3 && (i+n)%4 != 0 && rnd.IntN(3) > 0 || e.machines <= 3 && (i+n)%2 == 0 {
				continue
			}
			if r := resultOf(det, m, rel, rnd); r != nil {
				if s.content.unread {
					asUnread(det, r)
				}
				sick(s.life(m, r, core.OriginDetection, policy), n)
			}
		}
		for n := range e.feed {
			p := feedPackages[(n+i)%len(feedPackages)]
			v, there := feedVersions[rel.distro+" "+rel.version][p.name]
			if !there {
				continue
			}
			levels := []model.Level{model.LevelMedium, model.LevelHigh, model.LevelMedium, model.LevelLow, model.LevelMedium, model.LevelCritical}
			k := (n+i)%len(feedPackages)*20 + i/len(feedPackages)%20 // a flaw belongs to one package
			r := &model.Finding{ID: fmt.Sprintf("CVE-2026-%05d", 90000+k), Title: p.title + " in " + p.name, Verdict: model.VerdictExposed, Basis: model.BasisUnconditional, Severity: model.Severity{Label: levels[k%len(levels)]}, Priority: levels[k%len(levels)],
				Tier: model.TierT2, KEV: k == 63, Package: v[0], InstalledVersion: v[1], FixedVersion: v[2],
				MatchedRow: &model.Row{ID: rel.distro, Ecosystem: rel.eco, Distro: rel.distro, Release: rel.version, Package: v[0], Fixed: v[2], Status: model.StatusFixed, Source: model.RowSource{Name: "sample", URL: "https://example.com/feed", Licence: "unstated"}}}
			if v[2] == "" {
				r.MatchedRow.Status = model.StatusUnfixed
			}
			if slices.ContainsFunc(lives, func(l *life) bool { return l.f.DetectionID == r.ID }) {
				continue
			}
			sick(s.life(m, r, core.OriginFeed, policy), n)
		}
		var changes []core.FindingChange
		for _, l := range lives {
			changes = append(changes, core.FindingChange{Finding: l.f, New: true, Result: l.result, Events: l.events})
		}
		s.do(t, func(tx core.Tx) error { return tx.SaveFindings(ctx, changes, core.System("engine").Actor()) })
	}
	_ = start
}

// resultOf is an invented result of a real detection on a machine. The version
// rows are the real ones.
func resultOf(det *model.Detection, m core.Machine, rel release, rnd *rand.Rand) *model.Finding {
	var row *model.Row
	for i := range det.Applicability.Rows {
		r := &det.Applicability.Rows[i]
		if r.Distro == rel.distro && (r.Release == rel.version || strings.HasPrefix(r.Release, rel.version+".")) && r.Status == model.StatusFixed {
			row = r
		}
	}
	f := &model.Finding{ID: det.ID, Title: det.Title, Severity: det.Severity, Priority: det.Severity.Label, Tier: det.Validation.Tier, KEV: det.KEV, Reviewed: det.Provenance.Reviewed(), Confidence: model.ConfidenceLocal, References: det.References}
	if row == nil {
		pkg := det.Applicability.Rows[0].Package
		f.Verdict, f.Basis, f.Package, f.InstalledVersion = model.VerdictVersionUnknown, model.BasisNoRow, pkg, "3.1-2"
		f.Evidence = []model.FactValue{{Path: "os.id", Value: rel.distro}, {Path: "os.version_id", Value: rel.version}, {Path: "pkg." + pkg + ".version", Value: "3.1-2"}}
		if rnd.IntN(3) > 0 {
			return nil
		}
		return f
	}
	f.MatchedRow, f.Package, f.FixedVersion = row, row.Package, row.Fixed
	f.InstalledVersion = older(row.Fixed)
	f.Evidence = []model.FactValue{{Path: "os.id", Value: rel.distro}, {Path: "pkg." + row.Package + ".version", Value: f.InstalledVersion}}
	if det.Exposure == nil {
		if m.Tags[0] != "legacy" && rnd.IntN(12) > 0 {
			return nil // nearly everybody has installed these
		}
		f.Verdict, f.Basis = model.VerdictExposed, model.BasisUnconditional
		return f
	}
	switch k := rnd.IntN(8); {
	case k < 1:
		decide(f, model.VerdictExposed)
	case k < 5:
		decide(f, model.VerdictAffectedExposureUnknown)
	default:
		decide(f, model.VerdictAffectedNotExposed)
		f.Lowering = "The priority is not lowered, because no person approved that for this detection."
	}
	return f
}

// decide gives a result a verdict and the values that lead to it.
func decide(f *model.Finding, v model.Verdict) {
	type facts = []model.FactValue
	texts := func(list ...any) []any { return list }
	yes, no, unread := facts(nil), facts(nil), ""
	switch f.ID {
	case "CVE-2024-6387":
		yes = facts{{Path: "unit.ssh.service.enabled", Value: true}, {Path: "proc.sshd.running", Value: true}, {Path: "sshd.logingracetime", Value: "120"}}
		no, unread = facts{{Path: "unit.ssh.service.enabled", Value: false}, {Path: "unit.ssh.socket.enabled", Value: false}, {Path: "proc.sshd.running", Value: false}}, "proc.sshd"
	case "CVE-2021-23017":
		yes, no, unread = facts{{Path: "nginx.directives.resolver", Value: texts("127.0.0.53", "valid=30s")}}, facts{{Path: "nginx.directives.resolver", Value: texts()}}, "nginx.directives"
	case "CVE-2022-41741":
		yes, no, unread = facts{{Path: "nginx.directives.mp4", Value: true}}, facts{{Path: "nginx.directives.mp4", Value: false}}, "nginx.directives"
	case "CVE-2024-47176":
		active, key := model.FactValue{Path: "unit.cups-browsed.service.active", Value: true}, "kv./etc/cups/cups-browsed.conf"
		yes, no, unread = facts{active, {Path: key + ".browseremoteprotocols", Value: texts("dnssd", "cups")}}, facts{active, {Path: key + ".browseremoteprotocols", Value: texts("dnssd")}}, key
	case "CVE-2025-26465":
		key := "kv./etc/ssh/ssh_config"
		yes, no, unread = facts{{Path: key + ".verifyhostkeydns", Value: texts("ask")}}, facts{{Path: key + ".verifyhostkeydns", Value: texts("no")}}, key
	}
	f.Verdict, f.Evidence, f.MissingFacts = v, slices.Clip(f.Evidence[:min(len(f.Evidence), 2)]), nil
	switch v {
	case model.VerdictExposed:
		f.Basis, f.Evidence = model.BasisConditionMet, append(f.Evidence, yes...)
	case model.VerdictAffectedNotExposed:
		f.Basis, f.Evidence = model.BasisPreconditionFalse, append(f.Evidence, no...)
	case model.VerdictAffectedExposureUnknown:
		f.Basis, f.MissingFacts = model.BasisExposureUnknown, []string{unread}
	}
}

// older invents a version below another one.
func older(v string) string {
	for i := len(v) - 1; i >= 0; i-- {
		if v[i] > '1' && v[i] <= '9' {
			return v[:i] + string(v[i]-1) + v[i+1:]
		}
	}
	return "0." + v
}

func (s *sample) addExceptions(t testing.TB) {
	t.Helper()
	if len(s.machines) < 3 {
		return
	}
	open := func(f func(core.Finding) bool) (out []core.Finding) {
		s.view(t, func(r core.Reader) error {
			return each(ctx, func(p core.Page) (core.List[core.Finding], error) {
				return r.Findings(ctx, core.FindingFilter{States: []core.FindingState{core.FindingOpen}}, core.SortFindingUrgency, core.Descending, p)
			}, func(x core.Finding) error {
				if f(x) {
					out = append(out, x)
				}
				return nil
			})
		})
		return out
	}
	add := func(x core.Exception, ended time.Duration, why core.EndReason, by core.Actor) {
		x.ID = core.NewID()
		s.do(t, func(tx core.Tx) error {
			_, err := tx.InsertException(ctx, x)
			if err != nil {
				if core.AsError(err).Code == core.CodeConflict {
					return nil
				}
				return err
			}
			if ended > 0 {
				return tx.EndException(ctx, x.ID, why, by, sampleNow.Add(-ended))
			}
			return nil
		})
	}
	old := func(days int) func(core.Finding) bool {
		return func(f core.Finding) bool { return f.OpenedAt.Before(sampleNow.Add(-time.Duration(days) * day)) }
	}
	at := func(days int) time.Time { return sampleNow.Add(time.Duration(days) * day) }
	list := open(old(30))
	if len(list) == 0 {
		return
	}
	reasons := []string{"The vendor replaces this machine on 31 January. Only two admins can log in to it, and no service uses the package.", "The update waits for the end of the sale.", "No resolver is configured on this machine.", "The ssh client is our own build with the patch. The version does not show it.", "The package is patched by the vendor of the image."}
	for i := range min(4, len(list)) {
		f := list[(i*7)%len(list)]
		kind := core.ExceptionAcceptedRisk
		if i%3 == 2 {
			kind = core.ExceptionFalseAlarm
		}
		add(core.Exception{Kind: kind, Scope: core.ScopeFinding, FindingID: f.ID, DetectionID: f.DetectionID, Reason: reasons[i], CreatedBy: []core.Actor{hale, okafor}[i%2], CreatedAt: at(-12 + i), ExpiresAt: at(10 + 40*i)}, 0, "", core.Actor{})
	}
	if len(s.machines) < 10 {
		return
	}
	older := open(old(60))
	for i := range min(4, len(older)) {
		f := older[len(older)-1-i*3]
		add(core.Exception{Kind: core.ExceptionAcceptedRisk, Scope: core.ScopeFinding, FindingID: f.ID, DetectionID: f.DetectionID, Reason: reasons[(i+1)%len(reasons)], CreatedBy: okafor, CreatedAt: at(-55 + i*6), ExpiresAt: at(20)},
			time.Duration(30-i*7)*day, []core.EndReason{core.EndRevoked, core.EndWorse, core.EndRevoked, core.EndWorse}[i], hale)
	}
	add(core.Exception{Kind: core.ExceptionAcceptedRisk, Scope: core.ScopeTag, Tag: "office", DetectionID: list[len(list)/2].DetectionID, Reason: "The office machines are behind the firewall and are replaced in spring.", CreatedBy: hale, CreatedAt: at(-1), ExpiresAt: at(90)}, 0, "", core.Actor{})
}

func (s *sample) addDiscovery(t testing.TB) {
	d := core.Discovery{ID: core.NewID(), Network: "10.10.0.0/20", Ports: []int{22, 80, 443}, State: core.DiscoveryCompleted, RequestedBy: okafor, Total: 4094, Done: 4094, Found: 4, CreatedAt: sampleNow.Add(-6 * day), StartedAt: sampleNow.Add(-6 * day), FinishedAt: sampleNow.Add(-6*day + 4*time.Minute)}
	s.do(t, func(tx core.Tx) error {
		if err := tx.InsertDiscovery(ctx, d); err != nil {
			return err
		}
		ref := s.machines[0].Ref()
		return tx.AddDiscoveredHosts(ctx, []core.DiscoveredHost{
			{DiscoveryID: d.ID, Address: "10.10.0.11", OpenPorts: []int{22}, Machine: &ref, SeenAt: d.FinishedAt}, {DiscoveryID: d.ID, Address: "10.10.0.31", Name: "nas-old.example.internal", OpenPorts: []int{22, 80, 445}, SeenAt: d.FinishedAt},
			{DiscoveryID: d.ID, Address: "10.10.3.8", OpenPorts: []int{22}, SeenAt: d.FinishedAt}, {DiscoveryID: d.ID, Address: "10.10.8.117", Name: "desk-ops-17", OpenPorts: []int{22, 443}, SeenAt: d.FinishedAt},
		})
	})
}

func (s *sample) view(t testing.TB, f func(r core.Reader) error) {
	t.Helper()
	if err := s.store.View(ctx, f); err != nil {
		t.Fatal(err)
	}
}

// fakeContent is a content service with the detections of the repository.
type fakeContent struct {
	core.UnimplementedContent
	detections []*model.Detection
	stale      bool
	none       bool
	unread     bool      // nobody has read the detections: see unread_test.go
	signed     time.Time // zero is 18 hours ago
}

func readContent(t testing.TB) *fakeContent {
	t.Helper()
	files, err := filepath.Glob("../../../content/detections/*.json")
	if err != nil || len(files) == 0 {
		t.Fatalf("no detections: %v", err)
	}
	c := &fakeContent{}
	for _, name := range files {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		d, err := model.ParseDetection(data)
		if err != nil {
			t.Fatal(err)
		}
		if len(c.detections)%2 == 0 {
			d.Provenance.ReviewedBy = []string{[]string{"A. Moreau", "R. Lindqvist"}[len(c.detections)/2%2]}
		}
		c.detections = append(c.detections, d)
	}
	return c
}

func (c *fakeContent) Status(context.Context, core.Principal) (core.ContentStatus, error) {
	if c.none {
		return core.ContentStatus{}, nil
	}
	return core.ContentStatus{Active: true, Info: model.ContentInfo{ContentVersion: 42, GeneratedAt: cmp.Or(c.signed, sampleNow.Add(-18*time.Hour)), Verified: true, Stale: c.stale, DetectionsLoaded: len(c.detections)}}, nil
}

func (c *fakeContent) row(d *model.Detection) core.DetectionRow {
	r := core.DetectionRow{ID: d.ID, Title: d.Title, Severity: d.Severity.Label, KEV: d.KEV, Tier: d.Validation.Tier, Reviewed: d.Provenance.Reviewed(), Conditions: d.HasExposureLogic(), Probe: len(d.Probes) > 0}
	if c.unread { // as internal/console/engine has it
		r.Title, r.Automatic, r.KEV, r.SaysExploited = model.TitleUnread(d.Title), true, false, d.KEV
	}
	return r
}

func (c *fakeContent) Detections(_ context.Context, _ core.Principal, f core.DetectionFilter, _ core.Page) (core.List[core.DetectionRow], error) {
	var out core.List[core.DetectionRow]
	if f.Origin != core.OriginDetection { // the flaws of the version data are too many to read, and nobody reviews them one by one
		return out, core.Invalidf("origin", "The report asks for every flaw of the version data.")
	}
	for _, d := range c.detections {
		out.Items = append(out.Items, c.row(d))
	}
	return out, nil
}

func (c *fakeContent) Detection(_ context.Context, _ core.Principal, id string) (core.DetectionDetail, error) {
	for _, d := range c.detections {
		if d.ID == id {
			return core.DetectionDetail{Row: c.row(d), Detection: d, Summary: d.Summary, References: d.References}, nil
		}
	}
	return core.DetectionDetail{}, core.NotFoundf("There is no such detection.")
}
