package scan

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"provaset/internal/collect"
	"provaset/internal/collect/windowstest"
	"provaset/internal/content"
	"provaset/internal/model"
	"provaset/internal/rows"
)

// The day of recorded_test.go, so that both ways have the same clock.
var windowsDay = time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)

func startWindows(t *testing.T, m *windowstest.Machine) (string, Options) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if m.Key, err = ssh.NewPublicKey(public); err != nil {
		t.Fatal(err)
	}
	target := "ssh+windows://provaset@" + m.Start(t)
	return target, Options{Now: func() time.Time { return windowsDay }, Open: collect.OpenOptions{SSHSigner: crypto.Signer(private), ConnectTimeout: 5 * time.Second,
		SSHHostKey: func(_ context.Context, _, _ string, key []byte) error {
			if !slices.Equal(key, m.HostKey().Marshal()) {
				return errors.New("another key")
			}
			return nil
		}}}
}

// gives lets the machine answer with a recorded file, as its task would have written it.
func gives(t *testing.T, m *windowstest.Machine, file string, change func(doc, answers map[string]any)) {
	m.Answer = func(asked string) (string, string, int) {
		text, err := windowstest.Document(filepath.Join("../document/testdata", file+".json"), windowsDay.Add(-3*time.Hour), []string{m.PublicKey()}, change)
		if err != nil {
			t.Error(err)
		}
		return windowstest.Send(asked, text, windowsDay.Add(time.Minute)), "", 0
	}
}

func scanWindows(t *testing.T, target string, data *rows.Data, opts Options) model.TargetReport {
	t.Helper()
	rep, err := Run(context.Background(), &content.Set{Rows: data}, []string{target}, opts)
	if err != nil {
		t.Fatal(err)
	}
	return checked(t, rep).Targets[0]
}

func windowsRows(t *testing.T) *rows.Data {
	return makerFiles(t, nil,
		inventedRows("windows-server", "2022", "10.0.20348", `{"10.0.20348.5870":"2026-11","10.0.20348.6016":"2026-12"}`,
			`{"package":"windows-x64","fixed":{"10.0.20348.5870":["2099-0001"],"10.0.20348.6016":["2099-0002"]},"undetermined":["2099-0003"]}`),
		inventedRows("windows-client", "11-26h2", "10.0.26300", `{"10.0.26300.6500":"2026-10","10.0.26300.6750":"2026-11","10.0.26300.7000":"2026-12"}`,
			`{"package":"windows-x64","fixed":{"10.0.26300.6500":["2099-0001"],"10.0.26300.6750":["2099-0002"],"10.0.26300.7000":["2099-0004"]},"undetermined":["2099-0003"]}`))
}

// A document that came over SSH is judged like the same one in a file: no rule about "not affected" is
// softer, and only the sentences about the way differ.
func TestOverSSHCountsLikeARecordedFile(t *testing.T) {
	data := windowsRows(t)
	files, err := filepath.Glob("../document/testdata/*.json")
	if err != nil || len(files) < 9 {
		t.Fatal(files, err)
	}
	for _, f := range files {
		name := strings.TrimSuffix(filepath.Base(f), ".json")
		m := &windowstest.Machine{}
		target, opts := startWindows(t, m)
		var steps []Step
		opts.OnStep = func(_ string, s Step) { steps = append(steps, s) }
		gives(t, m, name, nil)
		over := scanWindows(t, target, data, opts)
		file := scanRecorded(t, "facts:"+name, data, nil)
		if over.Error != "" || !reflect.DeepEqual(over.Findings, file.Findings) || over.Counts != file.Counts || !reflect.DeepEqual(over.RowData, file.RowData) {
			t.Errorf("%s: %q\n%s\n%s", name, over.Error, answersOf(over), answersOf(file))
		}
		if over.Transport != model.TransportSSH || !strings.HasPrefix(over.ID, "127.0.0.1") || strings.Contains(over.ID, "provaset") || !slices.Equal(steps, []Step{StepRead, StepCheck}) {
			t.Errorf("%s: %s %s %v", name, over.Transport, over.ID, steps)
		}
		// One sentence is about the way, and it stands in the same place. All the others are the same.
		way := slices.IndexFunc(over.Incomplete, func(s string) bool { return strings.Contains(s, "the machine wrote its facts on 2026-12-25T21:00:00Z") })
		if way < 0 || len(over.Incomplete) != len(file.Incomplete) || !strings.Contains(file.Incomplete[way], "recorded") ||
			!slices.Equal(slices.Delete(slices.Clone(over.Incomplete), way, way+1), slices.Delete(slices.Clone(file.Incomplete), way, way+1)) {
			t.Errorf("%s: %q\n%q", name, over.Incomplete, file.Incomplete)
		}
		if asked, signed := m.Asked(); len(asked) != 1 || !strings.HasPrefix(asked[0], "exec facts-") || signed != 1 {
			t.Errorf("%s: %q, %d", name, asked, signed)
		}
	}
}

// Every answer that is not certainly one of this machine and of today leaves the target unread: no finding
// is made, none is confirmed and none is resolved.
func TestAWindowsMachineThatWasNotRead(t *testing.T) {
	data := windowsRows(t)
	stored := ""
	for name, c := range map[string]struct {
		m      func(m *windowstest.Machine)
		change func(doc, answers map[string]any)
		want   string
	}{
		"a prompt": {func(m *windowstest.Machine) {
			m.Answer = says("Microsoft Windows [Version 10.0]\r\n\r\nC:\\Users\\provaset>", 0)
		}, nil, "not limited to its one program"},
		"a stored one": {func(m *windowstest.Machine) { m.Answer = says(stored, 0) }, nil, "another question"},
		"nothing":      {func(m *windowstest.Machine) { m.Answer = says("", 0) }, nil, "answered nothing"},
		"an open guard": {nil, func(_, a map[string]any) {
			a["guard.program_writable_by_others"] = map[string]any{"state": "ok", "value": true}
		}, "somebody who is no administrator may change"},
		"a server whose task stands still": {nil, func(d, _ map[string]any) { d["collected_at"] = "2026-12-25T14:00:00Z" }, "10 hours old"},
		"an old one":                       {nil, func(d, _ map[string]any) { d["collected_at"] = "2026-12-20T10:00:00Z" }, "134 hours old"},
		"a copied one": {nil, func(d, _ map[string]any) {
			d["host_keys"] = []string{"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAnotherMachine"}
		}, "other host keys"},
		"a Linux host": {func(m *windowstest.Machine) { m.Greeting = "SSH-2.0-OpenSSH_9.2p1" }, nil, "no Windows answers"},
	} {
		m := &windowstest.Machine{}
		if name == "a stored one" {
			stored = windowstest.Send("facts-0123456789abcdef0123456789abcdef", "{}", windowsDay)
		}
		if c.m != nil {
			c.m(m)
		}
		target, opts := startWindows(t, m)
		if m.Answer == nil {
			gives(t, m, "server-2022-administrator", c.change)
		}
		opts.OnResult = func(_ string, r Result) { t.Errorf("%s: a result %+v", name, r) }
		opts.OnFacts = func(string, *model.Facts) { t.Errorf("%s: facts are handed on", name) }
		tr := scanWindows(t, target, data, opts)
		if !strings.Contains(tr.Error, c.want) || len(tr.Findings) != 0 || tr.Counts != (model.Counts{}) {
			t.Errorf("%s: %q %d findings", name, tr.Error, len(tr.Findings))
		}
		if _, err := Facts(context.Background(), target, nil, opts); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: facts: %v", name, err)
		}
	}
}

func says(text string, status int) func(string) (string, string, int) {
	return func(string) (string, string, int) { return text, "", status }
}

func TestWhatAWindowsMachineLacksIsSaid(t *testing.T) {
	m := &windowstest.Machine{}
	target, opts := startWindows(t, m)
	gives(t, m, "server-2022-administrator", func(_, a map[string]any) {
		a["ssh.permit_tty_no"] = map[string]any{"state": "ok", "value": false}
		a["guard.ssh_key_writable_by_others"] = map[string]any{"state": "failed", "why": "Unknown"}
	})
	tr := scanWindows(t, target, windowsRows(t), opts)
	said := strings.Join(tr.Incomplete, "\n")
	if tr.Error != "" || !strings.Contains(said, "no ban on terminals") || !strings.Contains(said, "nobody knows whether only administrators may change the list of keys") {
		t.Errorf("%q\n%s", tr.Error, said)
	}
	// The task has failed since yesterday. The old facts of a Windows 11 count, and the report says so.
	gives(t, m, "windows-11-26h2-standard", func(d, _ map[string]any) { d["collected_at"] = "2026-12-25T00:00:00Z" })
	good := m.Answer
	m.Answer = func(asked string) (string, string, int) {
		out, text, status := good(asked)
		return strings.Replace(out, "Z ok-----", "Z ManagementException-----", 1), text, status
	}
	tr = scanWindows(t, target, windowsRows(t), opts)
	if said = strings.Join(tr.Incomplete, "\n"); tr.Error != "" || !strings.Contains(said, "could not read itself the last time (ManagementException)") || strings.Contains(said, "writes new ones") {
		t.Errorf("%q\n%s", tr.Error, said)
	}
	// A longer age than usual is a choice of the person who scans.
	gives(t, m, "server-2022-administrator", func(d, _ map[string]any) { d["collected_at"] = "2026-12-22T10:00:00Z" })
	opts.FactsMaxAge = 200 * time.Hour
	if tr := scanWindows(t, target, windowsRows(t), opts); tr.Error != "" {
		t.Error(tr.Error)
	}
	f, err := Facts(context.Background(), target, nil, opts)
	if err != nil || f.OS.VersionID != "2022" || f.Target.Transport != model.TransportSSH {
		t.Error(f, err)
	}
}
