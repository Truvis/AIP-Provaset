package windows

import (
	"fmt"
	"strings"
	"testing"

	"provaset/internal/model"
)

// witnesses returns a server with the number of the registry and the four builds
// beside it. "" means that the machine refused the answer.
func witnesses(update, started, file, lcu, store string) *model.Facts {
	x := server(update)
	for _, w := range []struct {
		name, n string
		into    *string
	}{{"started_build", started, &x.WinUpdate.StartedBuild}, {"kernel_file", file, &x.WinUpdate.KernelFile}, {"lcu_version", lcu, &x.WinUpdate.LCUVersion}, {"newest_rollup", store, &x.WinUpdate.NewestRollup}} {
		switch {
		case w.n == "":
			x.AddUnknown("winupdate."+w.name, "the machine refused the answer to an ordinary account")
		case strings.Contains(w.n, "."):
			*w.into = w.n
		default:
			*w.into = "10.0.26100." + w.n
		}
	}
	return x
}

// weighed says what the numbers alone decide about the four CVEs with a build,
// before anything is held back.
func weighed(t *testing.T, f *File, facts *model.Facts) (string, machine) {
	t.Helper()
	host, err := ParseBuild(facts.OS.Build)
	if err != nil {
		t.Fatal(err)
	}
	m := f.weigh(host.Update, facts)
	var out []string
	for _, bound := range f.months {
		out = append(out, [...]string{"affected", "open", "repaired"}[f.decide(m, bound.update)])
	}
	return strings.Join(out, " "), m
}

// The months of the file are January 32230, February 32370, March 32522 and
// April 32690. A hotpatch of March has a number between those of February and
// March, and an update outside of the cycle after February has one as well.
func TestTheKernelThatWasStarted(t *testing.T) {
	f := parse(t, head+body)
	const (
		january  = "repaired open open affected"
		february = "repaired repaired open affected"
	)
	for _, c := range []struct {
		name                              string
		update, started, file, lcu, store string
		want, why                         string // why is a part of the reason for the first open answer
		notStarted                        bool
	}{
		{"an update outside of the cycle that left the kernel alone", "32373", "32370", "32370", "32373", "32373", february, "the next one has the repair", false},
		{"a hotpatch of March on the baseline of January", "32440", "32230", "32230", "32440", "32440", january, "from the update 32230", false},
		{"the same, and only the registry knows the hotpatch", "32440", "32230", "32230", "32230", "32230", january, "knows none above 32230", false},
		{"a hotpatch on an unplanned baseline in February", "32440", "32370", "32370", "32440", "32440", february, "the next one has the repair", false},
		{"nobody may read which kernel was started", "32373", "", "32370", "32373", "32373", january, "is not known (the machine refused the answer to an ordinary account)", false},
		{"the file of the kernel was refused", "32373", "32370", "", "32373", "32373", january, "the file of the kernel is not known (the machine refused", false},
		{"the file of the kernel is of another release", "32373", "32370", "10.0.22621.40000", "32373", "32373", january, "from the update 32370", false},
		{"all but the registry was refused", "32373", "", "", "", "", january, "is not known (", false},
		{"the kernel of February is a little older than its update", "32373", "32366", "32366", "32373", "32373", january, "from the update 32366", false},
		{"a preview that brings a kernel, and a small update behind it", "32440", "32430", "32430", "32440", "32440", february, "", false},
		{"the same, and nobody knows the file", "32440", "32430", "", "32440", "32440", january, "from the update 32430", false},
		{"the log is from before February was taken back, a hotpatch of March came, and nobody knows the file", "32440", "32370", "", "32440", "32440", january, "from the update 32370", false},
		{"the log names the number of a hotpatch", "32440", "32440", "32230", "32440", "32440", january, "from the update 32440", true},
		{"the same, and April is on the disk", "32440", "32440", "32690", "32440", "32440", january, "from the update 32440", true},
		{"the same number everywhere is no hotpatch, so March is missing", "32440", "32440", "32440", "32440", "32440", "repaired repaired affected affected", "", false},
		{"the log is from before the upgrade", "32373", "10.0.22621.4000", "32370", "32373", "32373", january, "10.0.22621.4000, is none of this release", false},
		{"the log names more than the registry", "32373", "32522", "32522", "32373", "32373", january, "from the update 32522", false},
		{"February is on the disk and was not started", "32373", "32230", "32370", "32373", "32373", january, "from the update 32230", true},
		{"February was taken back, and the machine still runs it", "32373", "32370", "32230", "32373", "32373", january, "from the update 32370", true},
		{"behind a baseline whose kernel is a little older", "32700", "32684", "32684", "32700", "32700", "repaired repaired repaired repaired", "", false},
		{"behind a baseline that was never started", "32700", "32522", "32522", "32700", "32700", "repaired repaired repaired open", "probably never started", true},
		{"a monthly update that failed late: the number is too high", "32522", "32370", "32370", "32370", "32370", "repaired repaired open affected", "LCUVer beside it knows none above 32370", true},
		{"the same, and only the store says so", "32522", "32370", "32370", "", "32370", "repaired repaired open affected", "the store of Windows knows none above 32370", true},
		{"a monthly update, and the kernel is a little older", "32522", "32518", "32518", "32522", "32522", "repaired repaired repaired affected", "", false},
		{"a monthly update that was never started", "32522", "32370", "32370", "32522", "32522", "repaired repaired open affected", "probably never started", true},
	} {
		facts := witnesses(c.update, c.started, c.file, c.lcu, c.store)
		got, m := weighed(t, f, facts)
		if got != c.want || m.notStarted != c.notStarted {
			t.Errorf("%s:\n got %s, not started %v\nwant %s", c.name, got, m.notStarted, c.want)
		}
		r := Decide(f, facts, tested)
		if whys := fmt.Sprint(r.Unknown); !strings.Contains(whys, c.why) {
			t.Errorf("%s: %q is in no reason: %s", c.name, c.why, whys)
		}
		if r.RestartDue != c.notStarted || c.notStarted && len(r.NotAffected) != 0 {
			t.Errorf("%s: a restart is missing: %v, and %d CVEs are not affected", c.name, r.RestartDue, len(r.NotAffected))
		}
		if r = Decide(f, facts, Proven); len(r.NotAffected) != 0 {
			t.Errorf("%s: %s before test W5", c.name, say(r))
		}
	}
}

// Nobody knows which of two updates in a quarter month is the baseline, and the
// second one may have brought no new kernel.
func TestTwoUpdatesInOneMonth(t *testing.T) {
	f := parse(t, strings.Replace(head, `"2026-02"`, `"2026-01"`, 1)+body)
	if got, _ := weighed(t, f, witnesses("32440", "", "", "", "")); got != "repaired open open affected" {
		t.Error(got)
	}
	if got, m := weighed(t, f, witnesses("32522", "32370", "32370", "32522", "32522")); got != "repaired repaired open affected" || !m.notStarted {
		t.Errorf("%s, %v", got, m.notes)
	}
	f = parse(t, strings.Replace(head, `"2026-02"`, `"2026-03"`, 1)+body)
	if got, m := weighed(t, f, witnesses("32522", "32370", "32370", "32522", "32522")); got != "repaired repaired repaired affected" || m.notStarted {
		t.Errorf("%s, %v", got, m.notes)
	}
}

// Windows 11 26H2 calls itself 26300. Its files, its store and its log say 26100.
func TestTheFilesCanCarryAnOlderBuildLine(t *testing.T) {
	text := strings.NewReplacer(`"windows-server"`, `"windows-client"`, `"2025"`, `"11-26h2"`, "26100", "26300").Replace(head + body)
	f := parse(t, text)
	facts := witnesses("1", "32370", "32370", "32373", "32373")
	facts.OS.ID, facts.OS.VersionID, facts.OS.Build, facts.OS.Installation, facts.OS.Edition = model.WindowsClient, "11-26h2", "10.0.26300.32373", InstallClient, "Enterprise"
	if got, _ := weighed(t, f, facts); got != "repaired repaired open affected" {
		t.Error(got)
	}
	for _, c := range []struct {
		id, version, build string
		want               int
	}{
		{model.WindowsClient, "11-26h2", "10.0.26100.7", 7}, {model.WindowsClient, "11-26h2", "10.0.26300.7", 7}, {model.WindowsClient, "11-26h2", "10.0.26200.7", -1},
		{model.WindowsClient, "11-24h2", "10.0.26100.7", 7}, {model.WindowsClient, "11-24h2", "10.0.26300.7", -1},
		{model.WindowsClient, "11-23h2", "10.0.22621.7", 7}, {model.WindowsClient, "10-22h2", "10.0.19041.7", 7}, {model.WindowsClient, "10-21h2", "10.0.19041.7", 7},
		{model.WindowsServer, "2025", "10.0.26100.7", 7}, {model.WindowsServer, "2022", "10.0.26100.7", -1}, {model.WindowsServer, "2022", "10.0.0.7", -1},
		{model.WindowsServer, "", "10.0.26100.7", -1}, {model.WindowsServer, "2025", "10.0.26100", -1}, {model.WindowsServer, "2025", "", -1},
	} {
		n, ok := UpdateOf(&model.OSFact{ID: c.id, VersionID: c.version}, c.build)
		if ok != (c.want >= 0) || ok && n != c.want {
			t.Errorf("%s %s, %s: %d %v", c.id, c.version, c.build, n, ok)
		}
	}
}
