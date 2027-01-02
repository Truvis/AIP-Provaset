package collect

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"provaset/internal/model"
	"provaset/schema"
)

// fakeCmd is the recorded outcome of one command line.
type fakeCmd struct {
	stdout string
	stderr string
	exit   int
	err    error
}

// fakeTransport is a live target made of a fixture directory tree and
// recorded command output. Files come from a rootfs transport over the
// tree, plus an overlay for runtime files such as /proc/sys. A command that
// was not recorded does not exist on the target.
type fakeTransport struct {
	dir string // the tree, when liveTree made it
	*rootfsTransport
	kind    string
	id      string
	live    bool
	cmds    map[string]fakeCmd
	overlay map[string]string
	fail    map[string]error // path -> error for ReadFile, Stat and ReadDir
	calls   []string
	ctimes  map[string]int64 // path -> time of the last change, if not that of the content
}

func (f *fakeTransport) Kind() string { return f.kind }
func (f *fakeTransport) ID() string   { return f.id }
func (f *fakeTransport) Live() bool   { return f.live }

func (f *fakeTransport) Run(ctx context.Context, argv []string, _ time.Duration) (*CommandResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !f.live {
		return nil, ErrOffline
	}
	if err := validateArgv(argv); err != nil {
		return nil, err
	}
	line := strings.Join(argv, " ")
	f.calls = append(f.calls, line)
	c, ok := f.cmds[line]
	if !ok {
		return nil, ErrCommandNotFound
	}
	if c.err != nil {
		return nil, c.err
	}
	return &CommandResult{Stdout: []byte(c.stdout), Stderr: []byte(c.stderr), ExitCode: c.exit}, nil
}

func (f *fakeTransport) ReadFile(ctx context.Context, p string, maxBytes int64) ([]byte, error) {
	if err, ok := f.fail[p]; ok {
		return nil, err
	}
	if content, ok := f.overlay[p]; ok {
		if int64(len(content)) > maxBytes {
			return nil, ErrTooLarge
		}
		return []byte(content), nil
	}
	return f.rootfsTransport.ReadFile(ctx, p, maxBytes)
}

func (f *fakeTransport) Stat(ctx context.Context, p string) (FileInfo, error) {
	if err, ok := f.fail[p]; ok {
		return FileInfo{}, err
	}
	if content, ok := f.overlay[p]; ok {
		return FileInfo{Size: int64(len(content)), Mode: 0o644}, nil
	}
	for name := range f.overlay {
		if strings.HasPrefix(name, strings.TrimSuffix(p, "/")+"/") {
			return FileInfo{Mode: 0o755, IsDir: true}, nil
		}
	}
	return f.rootfsTransport.Stat(ctx, p)
}

func (f *fakeTransport) ReadDir(ctx context.Context, p string) ([]DirEntry, error) {
	if err, ok := f.fail[p]; ok {
		return nil, err
	}
	entries, err := f.rootfsTransport.ReadDir(ctx, p)
	if !isNotExist(err) || !strings.HasPrefix(p, "/sys/") {
		return entries, err
	}
	seen := map[string]bool{}
	for name := range f.overlay {
		if rest, ok := strings.CutPrefix(name, strings.TrimSuffix(p, "/")+"/"); ok {
			first, _, isDir := strings.Cut(rest, "/")
			if !seen[first] {
				seen[first] = true
				entries = append(entries, DirEntry{Name: first, IsDir: isDir})
			}
		}
	}
	if len(entries) == 0 {
		return nil, err
	}
	return entries, nil
}

// identify gives every file the time of its last change that a test has set for
// its content. The time of the kernel cannot be set. ctimes holds the others.
func (f *fakeTransport) identify(ctx context.Context, paths []string) map[string]fileID {
	out := f.rootfsTransport.identify(ctx, paths)
	for p, id := range out {
		id.ctime = id.mtime
		if at, ok := f.ctimes[p]; ok {
			id.ctime = at
		}
		out[p] = id
	}
	return out
}

// linkTimes gives a link the time that a test has set for it under its name with "link:" in front.
func (f *fakeTransport) linkTimes(_ context.Context, paths []string) (map[string]int64, bool) {
	out := map[string]int64{}
	for _, p := range paths {
		if at, ok := f.ctimes["link:"+p]; ok {
			out[p] = at
		}
	}
	return out, true
}

func (f *fakeTransport) resolvePath(ctx context.Context, p string) (string, error) {
	if _, ok := f.overlay[p]; ok {
		return p, nil
	}
	return f.rootfsTransport.resolvePath(ctx, p)
}

// statusOf is a /proc/<pid>/status of a process of one user.
func statusOf(uid int) string {
	return fmt.Sprintf("Name:\tx\nState:\tS (sleeping)\nUid:\t%d\t%d\t%d\t%d\nGid:\t0\t0\t0\t0\n", uid, uid, uid, uid)
}

// ran reports whether a command line starting with prefix was run.
func (f *fakeTransport) ran(prefix string) bool {
	for _, c := range f.calls {
		if strings.HasPrefix(c, prefix) {
			return true
		}
	}
	return false
}

func fixtureRoot(name string) string {
	return filepath.Join("testdata", "rootfs", name)
}

// openFixture opens a fixture tree as an offline rootfs target.
func openFixture(t *testing.T, name string) *rootfsTransport {
	t.Helper()
	return openTree(t, fixtureRoot(name))
}

func openTree(t *testing.T, dir string) *rootfsTransport {
	t.Helper()
	tr, err := Open("rootfs:"+dir, OpenOptions{})
	if err != nil {
		t.Fatalf("open rootfs %s: %v", dir, err)
	}
	t.Cleanup(func() { tr.Close() })
	return tr.(*rootfsTransport)
}

// liveFixture returns a live fake target over a fixture tree.
func liveFixture(t *testing.T, name string, cmds map[string]fakeCmd) *fakeTransport {
	t.Helper()
	return liveTree(t, fixtureRoot(name), cmds)
}

func liveTree(t *testing.T, dir string, cmds map[string]fakeCmd) *fakeTransport {
	t.Helper()
	if cmds == nil {
		cmds = map[string]fakeCmd{}
	}
	return &fakeTransport{
		rootfsTransport: openTree(t, dir),
		dir:             dir,
		kind:            model.TransportSSH,
		id:              "host1",
		live:            true,
		cmds:            cmds,
		overlay:         map[string]string{},
		fail:            map[string]error{},
	}
}

// recorded returns a recorded command output from testdata/cmd.
func recorded(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "cmd", filepath.FromSlash(name)))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// writeTree creates a directory tree in a temporary directory. A value that
// starts with "-> " makes a symbolic link to the rest. A key that ends in
// "/" makes a directory. The root is returned.
func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := filepath.Join(t.TempDir(), "root")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		content := files[name]
		full := filepath.Join(root, filepath.FromSlash(name))
		if strings.HasSuffix(name, "/") {
			if err := os.MkdirAll(full, 0o755); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if target, ok := strings.CutPrefix(content, "-> "); ok {
			if err := os.Symlink(target, full); err != nil {
				t.Fatal(err)
			}
			continue
		}
		mode := os.FileMode(0o644)
		if strings.HasPrefix(content, "#!") && !strings.HasPrefix(content, "#!/bin/sh\n# not executable\n") {
			mode = 0o755
		}
		if err := os.WriteFile(full, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// fixedNow pins the collection time for a test.
func fixedNow(t *testing.T) time.Time {
	t.Helper()
	at := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	old := now
	now = func() time.Time { return at }
	t.Cleanup(func() { now = old })
	return at
}

// collectOK runs Collect, checks the result against the facts schema and
// checks that every requested fact is accounted for.
func collectOK(t *testing.T, tr Transport, reqs ...model.FactRequest) *model.Facts {
	t.Helper()
	facts, err := Collect(context.Background(), tr, reqs)
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	checkFactsSchema(t, facts)
	checkAccounted(t, facts, reqs)
	return facts
}

// checkAccounted enforces the rule the whole package exists for: every
// fact that was asked for is either collected or listed as unknown. Never
// both, and never neither. os and pkg are always asked for.
func checkAccounted(t *testing.T, facts *model.Facts, reqs []model.FactRequest) {
	t.Helper()
	_, conflicts := dedupeRequests(reqs)
	exactlyOne := func(path string, collected bool) {
		t.Helper()
		unknown := facts.IsUnknown(path)
		switch {
		case collected && unknown:
			t.Errorf("%s is both collected and listed as unknown", path)
		case !collected && !unknown:
			t.Errorf("%s is neither collected nor listed as unknown", path)
		}
	}
	exactlyOne(model.UnknownOS, facts.OS != nil)
	exactlyOne(model.UnknownPkg, facts.Pkg != nil)
	for _, r := range reqs {
		switch r.Fact {
		case model.FactUnit:
			u, ok := facts.Unit[r.Name]
			if !ok {
				t.Errorf("unit[%s] has no entry", r.Name)
			}
			exactlyOne(model.UnknownUnitEnabled(r.Name), u.Enabled != nil)
			exactlyOne(model.UnknownUnitActive(r.Name), u.Active != nil)
		case model.FactListeners:
			exactlyOne(model.UnknownListeners, facts.Listeners != nil)
		case model.FactSSHD:
			exactlyOne(model.UnknownSSHD, facts.SSHD != nil)
		case model.FactNginx:
			exactlyOne(model.UnknownNginx, facts.Nginx != nil)
			if facts.Nginx != nil {
				exactlyOne(model.UnknownNginxVersion, facts.Nginx.Version != "")
				exactlyOne(model.UnknownNginxModules, facts.Nginx.Modules != nil)
				if facts.Nginx.Directives == nil {
					t.Error("nginx is collected and has no directive list")
				}
			}
		case model.FactKV:
			_, ok := facts.KV[r.Path]
			if conflicts[r.ID()] && ok {
				t.Errorf("kv[%s] has a value despite a format conflict", r.Path)
			}
			exactlyOne(model.UnknownKV(r.Path), ok)
		case model.FactFile:
			_, ok := facts.File[r.Path]
			exactlyOne(model.UnknownFile(r.Path), ok)
		case model.FactSysctl:
			// A key the kernel does not have is known and has no entry,
			// so "collected" means the group is there and the key is
			// not listed as unknown.
			_, has := facts.Sysctl[r.Key]
			unknown := facts.IsUnknown(model.UnknownSysctl(r.Key))
			if unknown && has {
				t.Errorf("sysctl[%s] has a value and is listed as unknown", r.Key)
			}
			if !unknown && facts.Sysctl == nil {
				t.Errorf("sysctl[%s] is neither collected nor listed as unknown", r.Key)
			}
		case model.FactProc:
			_, ok := facts.Proc[r.Name]
			exactlyOne(model.UnknownProc(r.Name), ok)
		case model.FactProduct:
			// A product that is not installed is known and has no entry.
			_, has := facts.Product[r.Name]
			unknown := facts.IsUnknown(model.UnknownProduct(r.Name))
			if unknown && has {
				t.Errorf("product[%s] has a value and is listed as unknown", r.Name)
			}
			if !unknown && facts.Product == nil {
				t.Errorf("product[%s] is neither collected nor listed as unknown", r.Name)
			}
		case model.FactKernel:
			exactlyOne(model.UnknownKernel, facts.Kernel != nil)
			if k := facts.Kernel; k != nil {
				exactlyOne(model.UnknownKernelPackage, k.Package != "")
				exactlyOne(model.UnknownKernelVersion, k.PackageVersion != "")
				exactlyOne(model.UnknownKernelNewer, k.NewerInstalled != nil)
				exactlyOne(model.UnknownKernelArgs, k.Args != nil)
			}
		case model.FactKmod:
			for _, field := range model.KmodFields() {
				exactlyOne(model.UnknownKmod(r.Name, field), facts.Kmod[r.Name].Field(field) != nil)
			}
		case model.FactIni, model.FactDirectives, model.FactXMLConf, model.FactJSONConf, model.FactYAMLConf:
			settings, ok := facts.ConfByFact(r.Fact)[r.Path]
			exactlyOne(model.UnknownConf(r.Fact, r.Path), ok)
			for _, key := range r.Keys.List() {
				_, has := settings[key]
				if ok && !conflicts[r.ID()] {
					exactlyOne(model.UnknownConfKey(r.Fact, r.Path, key), has)
				}
			}
		case model.FactHTTPD:
			exactlyOne(model.UnknownHTTPD, facts.HTTPD != nil)
			if h := facts.HTTPD; h != nil {
				exactlyOne(model.UnknownHTTPDVersion, h.Version != "")
				exactlyOne(model.UnknownHTTPDModules, h.Modules != nil)
				for _, key := range r.Keys.List() {
					_, has := h.Directives[key]
					exactlyOne(model.UnknownHTTPDDirective(key), has)
				}
			}
		case model.FactInstances:
			list, ok := facts.Instances[r.Name]
			exactlyOne(model.UnknownInstances(r.Name), ok)
			for _, i := range list {
				part := func(name string, collected bool) {
					t.Helper()
					if unknown := i.WhyUnknown(name) != ""; unknown == collected {
						t.Errorf("%s of %s %q: collected %v, unknown %v", name, r.Name, i.Name, collected, unknown)
					}
				}
				part(model.InstanceEnabled, i.Enabled != nil)
				part(model.InstanceRunning, i.Running != nil)
				part(model.InstanceReplaced, i.Replaced != nil)
				part(model.InstanceExe, i.Exe != "")
				part(model.InstanceArgs, i.Args != nil)
				part(model.InstanceConfig, i.Config != nil)
				part(model.InstanceListen, i.Listen != nil)
				if r.Keys != "" {
					part(model.InstanceSettings, i.Settings != nil)
				}
				for _, key := range r.Keys.List() {
					if i.Settings != nil {
						_, has := i.Settings[key]
						part(model.InstanceSetting(key), has)
					}
				}
			}
		case model.FactPHP:
			exactlyOne(model.UnknownPHP, facts.PHP != nil)
			if facts.PHP != nil {
				for _, s := range facts.PHP.SAPIs {
					for _, key := range r.Keys.List() {
						if _, has := s.Settings[key]; !has {
							t.Errorf("php: %s has no entry for %s", s.Name, key)
						}
					}
				}
			}
		}
	}
}

func checkFactsSchema(t *testing.T, facts *model.Facts) []byte {
	t.Helper()
	doc, err := json.Marshal(facts)
	if err != nil {
		t.Fatalf("marshal facts: %v", err)
	}
	if err := schema.Validate(schema.FactsID, doc); err != nil {
		t.Fatalf("facts do not validate against the schema: %v\n%s", err, doc)
	}
	for _, u := range facts.Unknown {
		if !model.ValidUnknownPath(u.Path) {
			t.Errorf("unknown path %q is not canonical", u.Path)
		}
	}
	return doc
}

// reasonOf returns the reason a path is unknown, or "" when it is not
// listed.
func reasonOf(facts *model.Facts, path string) string {
	for _, u := range facts.Unknown {
		if u.Path == path {
			return u.Reason
		}
	}
	return ""
}

func wantUnknown(t *testing.T, facts *model.Facts, path, reasonPart string) {
	t.Helper()
	reason := reasonOf(facts, path)
	if reason == "" {
		t.Errorf("%s is not listed as unknown; unknown = %v", path, facts.Unknown)
		return
	}
	if !strings.Contains(reason, reasonPart) {
		t.Errorf("%s: reason %q does not contain %q", path, reason, reasonPart)
	}
}

func wantKnown(t *testing.T, facts *model.Facts, path string) {
	t.Helper()
	if reason := reasonOf(facts, path); reason != "" {
		t.Errorf("%s is unknown (%s), expected it to be collected", path, reason)
	}
}

// Request constructors keep the tests short.
func unitReq(name string) model.FactRequest {
	return model.FactRequest{Fact: model.FactUnit, Name: name}
}
func procReq(name string) model.FactRequest {
	return model.FactRequest{Fact: model.FactProc, Name: name}
}
func productReq(name string) model.FactRequest {
	return model.FactRequest{Fact: model.FactProduct, Name: name}
}
func fileReq(p string) model.FactRequest { return model.FactRequest{Fact: model.FactFile, Path: p} }
func sysctlReq(k string) model.FactRequest {
	return model.FactRequest{Fact: model.FactSysctl, Key: k}
}
func kvReq(p, format string) model.FactRequest {
	return model.FactRequest{Fact: model.FactKV, Path: p, Format: format}
}

var (
	listenersReq = model.FactRequest{Fact: model.FactListeners}
	sshdReq      = model.FactRequest{Fact: model.FactSSHD}
	nginxReq     = model.FactRequest{Fact: model.FactNginx}
)

// permissionDenied is the error a transport returns for a file the account
// may not read.
var permissionDenied = &fs.PathError{Op: "open", Path: "x", Err: fs.ErrPermission}

// boolText renders a *bool for messages.
func boolText(b *bool) string {
	switch {
	case b == nil:
		return "unknown"
	case *b:
		return "true"
	}
	return "false"
}
