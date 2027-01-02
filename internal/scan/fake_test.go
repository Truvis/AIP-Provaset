package scan

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"provaset/internal/collect"
	"provaset/internal/content"
	"provaset/internal/model"
	"provaset/internal/report"
	"provaset/internal/spectest"
	"provaset/schema"
)

// fakeHost is a target made of a directory tree and recorded command output.
// Files are read through a real rootfs transport over the tree. A command
// that was not recorded does not exist on the host.
type fakeHost struct {
	files map[string]string // path below the root -> content, "-> x" is a link
	cmds  map[string]string // command line -> stderr and stdout text
	// openErr, openPanic and hang make opening the host fail, panic or not
	// return before the test ends.
	openErr   error
	openPanic string
	hang      chan struct{}
	offline   bool
	noProc    bool // it hides its processes
	// stuck makes every file read wait until the transport is closed. deaf
	// makes it wait until the test ends.
	stuck, deaf bool
	// denied are files that the account may not read.
	denied   map[string]bool
	released chan struct{}
	// delay slows the host down, so that it finishes after its neighbours.
	delay time.Duration
	// lag is how long reading a file etc/sysctl.d/slow-... takes.
	lag time.Duration

	mu     sync.Mutex
	reads  []string
	runs   []string
	closed int
}

type fakeTransport struct {
	collect.Transport
	name string
	h    *fakeHost
	shut bool // somebody has closed the connection
}

func (f *fakeTransport) Kind() string {
	if f.h.offline {
		return model.TransportRootfs
	}
	return model.TransportSSH
}
func (f *fakeTransport) ID() string { return f.name }
func (f *fakeTransport) Live() bool { return !f.h.offline }

func (f *fakeTransport) note(list *[]string, s string) {
	f.h.mu.Lock()
	defer f.h.mu.Unlock()
	*list = append(*list, s)
}

func (f *fakeTransport) ReadFile(ctx context.Context, p string, max int64) ([]byte, error) {
	if err := collect.Spend(ctx); err != nil { // as if each file was a command
		return nil, err
	}
	f.note(&f.h.reads, p)
	if strings.HasPrefix(p, "/etc/sysctl.d/slow-") {
		time.Sleep(f.h.lag)
	}
	if f.h.stuck {
		<-f.h.released
		return nil, errors.New("connection closed")
	}
	if f.h.denied[strings.TrimPrefix(p, "/")] {
		return nil, fmt.Errorf("open %s: %w", p, fs.ErrPermission)
	}
	return f.Transport.ReadFile(ctx, p, max)
}

func (f *fakeTransport) Run(ctx context.Context, argv []string, _ time.Duration) (*collect.CommandResult, error) {
	if f.h.offline {
		return nil, collect.ErrOffline
	}
	if err := collect.Spend(ctx); err != nil {
		return nil, err
	}
	line := strings.Join(argv, " ")
	f.note(&f.h.runs, line)
	out, ok := f.h.cmds[line]
	if !ok {
		return nil, fmt.Errorf("%s: %w", argv[0], collect.ErrCommandNotFound)
	}
	return &collect.CommandResult{Stdout: []byte(out)}, nil
}

// Lost is what a connection says that somebody has closed.
func (f *fakeTransport) Lost() error {
	f.h.mu.Lock()
	defer f.h.mu.Unlock()
	if f.shut {
		return collect.ErrConnectionLost
	}
	return nil
}

func (f *fakeTransport) Close() error {
	f.h.mu.Lock()
	f.h.closed++
	f.shut = true
	if f.h.stuck && !f.h.deaf && f.h.closed == 1 {
		close(f.h.released)
	}
	f.h.mu.Unlock()
	return f.Transport.Close()
}

func (h *fakeHost) didRead(p string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, r := range h.reads {
		if r == p {
			return true
		}
	}
	return false
}

// lab opens fake hosts by target name and counts how many are open at the
// same time.
type lab struct {
	t     *testing.T
	hosts map[string]*fakeHost

	mu       sync.Mutex
	now, max int
}

func (l *lab) open(target string, _ collect.OpenOptions) (collect.Transport, error) {
	h, ok := l.hosts[target]
	if !ok {
		return nil, fmt.Errorf("no fake host for %s", target)
	}
	l.mu.Lock()
	l.now++
	l.max = max(l.max, l.now)
	l.mu.Unlock()
	defer func() {
		l.mu.Lock()
		l.now--
		l.mu.Unlock()
	}()
	time.Sleep(h.delay)
	switch {
	case h.openPanic != "":
		panic(h.openPanic)
	case h.hang != nil:
		<-h.hang
		return nil, errors.New("released")
	case h.openErr != nil:
		return nil, h.openErr
	}
	files := h.files
	if !h.offline && !h.noProc && files["proc/self/cgroup"] == "" { // a machine without containers
		files = maps.Clone(files)
		if files == nil {
			files = map[string]string{}
		}
		files["proc/self/cgroup"], files["proc/1/cgroup"] = "0::/user.slice\n", "0::/init.scope\n"
	}
	root := tree(l.t, files)
	rootfs, err := collect.Open("rootfs:"+root, collect.OpenOptions{})
	if err != nil {
		return nil, err
	}
	name := target[strings.LastIndexAny(target, "@:/")+1:]
	return &fakeTransport{Transport: rootfs, name: name, h: h}, nil
}

func tree(t *testing.T, files map[string]string) string {
	root := filepath.Join(t.TempDir(), "root")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Error(err)
	}
	for name, text := range files {
		full := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Error(err)
		}
		var err error
		if target, ok := strings.CutPrefix(text, "-> "); ok {
			err = os.Symlink(target, full)
		} else {
			err = os.WriteFile(full, []byte(text), 0o644)
		}
		if err != nil {
			t.Error(err)
		}
	}
	return root
}

// dpkg renders a dpkg status file: name, version, source per package.
func dpkg(pkgs ...[3]string) string {
	var b strings.Builder
	for _, p := range pkgs {
		fmt.Fprintf(&b, "Package: %s\nStatus: install ok installed\nArchitecture: amd64\nVersion: %s\n", p[0], p[1])
		if p[2] != "" {
			fmt.Fprintf(&b, "Source: %s\n", p[2])
		}
		b.WriteString("Description: test\n\n")
	}
	return b.String()
}

const (
	debian12   = "ID=debian\nVERSION_ID=\"12\"\nPRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\n"
	statusFile = "var/lib/dpkg/status"
)

// Synthetic detections: package demo on Debian 12, fixed in 2.0-1.
type detOpt func(map[string]any)

func detection(t testing.TB, id string, opts ...detOpt) []byte {
	t.Helper()
	facts := func(version string, more map[string]any) map[string]any {
		f := map[string]any{
			"os":  map[string]any{"id": "debian", "version_id": "12", "family": "debian"},
			"pkg": map[string]any{"demo": map[string]any{"version": version, "manager": "dpkg"}},
		}
		for k, v := range more {
			f[k] = v
		}
		return f
	}
	doc := map[string]any{
		"schema_version": "1.0", "id": id, "title": "Synthetic " + id, "summary": "Synthetic. Not a real vulnerability.",
		"severity":   map[string]any{"label": "high"},
		"references": []any{map[string]any{"url": "https://example.com/advisory", "kind": "advisory"}},
		"applicability": map[string]any{"rows": []any{map[string]any{
			"id": "debian-12", "ecosystem": "deb", "distro": "debian", "release": "12", "package": "demo", "package_kind": "binary",
			"fixed": "2.0-1", "status": "fixed",
			"source": map[string]any{"name": "example-tracker", "url": "https://example.com/tracker", "licence": "unstated"},
		}}},
		"requires":   []any{},
		"validation": map[string]any{"tier": "T3", "may_lower": false},
		"provenance": map[string]any{"authored_by": "human", "reviewed_by": []any{"reviewer-a"}, "sources": []any{}},
		"tests": []any{
			map[string]any{"name": "vulnerable", "facts": facts("1.0-1", nil), "expect": map[string]any{"verdict": "exposed"}},
			map[string]any{"name": "fixed", "facts": facts("2.0-1", nil), "expect": map[string]any{"verdict": "not_affected"}},
		},
	}
	for _, o := range opts {
		o(doc)
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// withKV adds an exposure condition on one key of a kv file.
func withKV(path, format string) detOpt {
	return func(doc map[string]any) {
		doc["requires"] = []any{map[string]any{"fact": "kv", "path": path, "format": format}}
		doc["exposure"] = map[string]any{
			"expr":        fmt.Sprintf(`"mode" in kv[%q] && "open" in kv[%q]["mode"]`, path, path),
			"description": "mode is open", "origin": "quoted",
			"evidence": []any{map[string]any{"quote": "Only when mode is open.", "url": "https://example.com/advisory"}},
		}
		base := doc["tests"].([]any)[0].(map[string]any)["facts"].(map[string]any)
		with := func(kv map[string]any) map[string]any {
			f := map[string]any{"os": base["os"], "pkg": base["pkg"]}
			if kv != nil {
				f["kv"] = map[string]any{path: kv}
			}
			return f
		}
		fixed := doc["tests"].([]any)[1]
		doc["tests"] = []any{
			map[string]any{"name": "open", "facts": with(map[string]any{"mode": []any{"open"}}), "expect": map[string]any{"verdict": "exposed"}},
			map[string]any{"name": "closed", "facts": with(map[string]any{"mode": []any{"closed"}}), "expect": map[string]any{"verdict": "affected_not_exposed"}},
			map[string]any{"name": "unreadable", "facts": with(nil), "expect": map[string]any{"verdict": "affected_exposure_unknown"}},
			fixed,
		}
	}
}

// withProbe adds a fingerprint of the Server header at one path.
func withProbe(path string) detOpt {
	return func(doc map[string]any) {
		doc["probes"] = []any{map[string]any{
			"id": "p1", "protocol": "http", "request": map[string]any{"method": "GET", "path": path},
			"match":    map[string]any{"header": "Server", "regex": "^demo/([0-9.]+)", "version_group": 1},
			"affected": map[string]any{"scheme": "generic", "introduced": "1.0", "fixed": "2.0"},
			"result":   "potential",
		}}
	}
}

func unreviewed(doc map[string]any) {
	doc["provenance"].(map[string]any)["reviewed_by"] = []any{}
}

func forPackage(name string) detOpt {
	return func(doc map[string]any) {
		doc["applicability"].(map[string]any)["rows"].([]any)[0].(map[string]any)["package"] = name
		for _, tc := range doc["tests"].([]any) {
			facts := tc.(map[string]any)["facts"].(map[string]any)
			facts["pkg"] = map[string]any{name: facts["pkg"].(map[string]any)["demo"]}
		}
	}
}

// contentSet loads raw detections the way "scan --content" loads an unsigned
// directory, lint included. Every detection must load.
func contentSet(t testing.TB, raws ...[]byte) *content.Set {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "detections"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, raw := range raws {
		det, err := model.ParseDetection(raw)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "detections", det.FileName()), raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	set, err := content.LoadDir(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := set.Revalidate(Validate); err != nil {
		t.Fatal(err)
	}
	if len(set.Skipped) > 0 {
		t.Fatalf("test content does not load: %+v", set.Skipped)
	}
	return set
}

// samples loads the detections of the repository.
func samples(t testing.TB) *content.Set {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(spectest.RepoRoot(t), "content", "detections", "*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no sample detections: %v", err)
	}
	var raws [][]byte
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		raws = append(raws, raw)
	}
	return contentSet(t, raws...)
}

// checkReport writes the report as JSON and as a table, validates the JSON
// against the schema and checks that every loaded detection is accounted
// for on every target that was scanned.
func checkReport(t *testing.T, rep *model.Report) {
	t.Helper()
	var js, table bytes.Buffer
	if err := report.WriteJSON(&js, rep); err != nil {
		t.Fatal(err)
	}
	if err := schema.Validate(schema.ReportID, js.Bytes()); err != nil {
		t.Errorf("the report does not validate: %v\n%s", err, js.String())
	}
	if err := report.WriteTable(&table, rep); err != nil {
		t.Fatal(err)
	}
	for _, tr := range rep.Targets {
		if tr.Error != "" {
			if len(tr.Findings) != 0 || tr.Counts.Total() != 0 {
				t.Errorf("%s failed and still has findings or counts", tr.Target)
			}
			if !strings.Contains(table.String(), "\nnot scanned: "+tr.Target) {
				t.Errorf("the table does not name the failed target %s", tr.Target)
			}
			continue
		}
		if n := tr.DetectionsEvaluated + len(tr.DetectionsFailed) + tr.DetectionsWithoutProbe; n != rep.Content.DetectionsLoaded {
			t.Errorf("%s: %d evaluated + %d failed + %d without probe is not the %d loaded", tr.Target,
				tr.DetectionsEvaluated, len(tr.DetectionsFailed), tr.DetectionsWithoutProbe, rep.Content.DetectionsLoaded)
		}
	}
}

func findingOf(tr model.TargetReport, id string) *model.Finding {
	for i := range tr.Findings {
		if tr.Findings[i].ID == id {
			return &tr.Findings[i]
		}
	}
	return nil
}
