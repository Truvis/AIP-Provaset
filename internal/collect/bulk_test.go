package collect

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/model"
)

// countingFS is a remoteFS over the tools of this machine that counts the
// commands.
func countingFS(t *testing.T, count *int) remoteFS {
	inner := unprivilegedFS(t)
	return remoteFS{run: func(ctx context.Context, argv []string, d time.Duration, m int64) (*CommandResult, error) {
		*count++
		return inner.run(ctx, argv, d, m)
	}}
}

func TestReadMany(t *testing.T) {
	files := map[string]string{
		"d/a": "one\n", "d/b": "==> /etc/shadow <==\nno new line", "d/c": strings.Repeat("x", 3000), "d/empty": "",
		"d/link": "-> a", "d/x.key": "MARKER", "d/tokey": "-> x.key", "d/sub/": "", "d/big": strings.Repeat("y", 5000), "d/w\u00fc": "z",
	}
	root := writeTree(t, files)
	openWay(t, root)
	count := 0
	rfs := countingFS(t, &count)
	var paths []string
	for _, name := range []string{"a", "b", "c", "empty", "link", "x.key", "tokey", "sub", "big"} {
		paths = append(paths, root+"/d/"+name)
	}
	got := rfs.readMany(t.Context(), paths, 4096)
	want := map[string]string{"a": files["d/a"], "b": files["d/b"], "c": files["d/c"], "link": "one\n"}
	if len(got) != len(want) {
		t.Errorf("read %d files, want %d", len(got), len(want))
	}
	for name, content := range want {
		if string(got[root+"/d/"+name]) != content {
			t.Errorf("%s = %.40q", name, got[root+"/d/"+name])
		}
	}
	if count != 3 {
		t.Errorf("%d commands", count)
	}
	// One path that is not there, in a directory that is not there, ends the
	// batch. The files are then read one by one.
	if got := rfs.readMany(t.Context(), append(paths[:2:2], root+"/no/such"), 4096); got != nil {
		t.Errorf("a batch with an error returned %d files", len(got))
	}
}

func TestLookMany(t *testing.T) {
	root := writeTree(t, map[string]string{"d/a": "one\n", "d/link": "-> a", "d/sub/": "", "d/tosub": "-> sub", "d/dangling": "-> nowhere"})
	openWay(t, root)
	count := 0
	rfs := countingFS(t, &count)
	paths := func(names ...string) (out []string) {
		for _, n := range names {
			out = append(out, root+"/d/"+n)
		}
		return out
	}
	// Links are followed. What is not there is told apart from what cannot be
	// looked at.
	got, missing := rfs.lookMany(t.Context(), paths("a", "link", "sub", "tosub", "dangling", "none", "a/b"))
	if count != 1 || len(got) != 4 || !slices.Equal(missing, paths("dangling", "none", "a/b")) {
		t.Fatalf("%d commands, %d answers, missing %v", count, len(got), missing)
	}
	for _, p := range paths("a", "link", "sub", "tosub") {
		want, err := rfs.Stat(t.Context(), p)
		if err != nil || got[p] != want {
			t.Errorf("%s: %+v, one by one %+v, %v", p, got[p], want, err)
		}
	}
	for name, res := range map[string]CommandResult{
		"no permission":        {ExitCode: 1, Stderr: []byte("stat: cannot statx '/a': Permission denied\n")},
		"another path":         {Stdout: []byte("1 81a4 /c\n"), Stderr: []byte("stat: cannot statx '/c': No such file or directory\n")},
		"no number":            {Stdout: []byte("x 81a4 /a\n")},
		"no mode":              {Stdout: []byte("1 /a\n")},
		"a text of its own":    {ExitCode: 1, Stderr: []byte("sh: '/a': No such file or directory\n")},
		"nothing about a path": {ExitCode: 1},
	} {
		fake := remoteFS{run: func(context.Context, []string, time.Duration, int64) (*CommandResult, error) { return &res, nil }}
		if got, missing := fake.lookMany(t.Context(), []string{"/a", "/b"}); len(got)+len(missing) != 0 {
			t.Errorf("%s: %v %v", name, got, missing)
		}
	}
	for _, text := range []string{"stat: cannot stat '/a': No such file or directory", "stat: can't stat '/a': No such file or directory", "stat: cannot statx '/a': Not a directory"} {
		fake := remoteFS{run: func(context.Context, []string, time.Duration, int64) (*CommandResult, error) {
			return &CommandResult{ExitCode: 1, Stderr: []byte(text + "\n")}, nil
		}}
		if _, missing := fake.lookMany(t.Context(), []string{"/a", "/b"}); !slices.Equal(missing, []string{"/a"}) {
			t.Errorf("%q: missing %v", text, missing)
		}
	}
}

// The links of a directory are looked at in one command, also when one leads
// nowhere.
func TestGlobOfLinks(t *testing.T) {
	files := map[string]string{}
	for i := range 40 {
		files[fmt.Sprintf("avail/m%02d.load", i)] = "x\n"
		files[fmt.Sprintf("on/m%02d.load", i)] = fmt.Sprintf("-> ../avail/m%02d.load", i)
	}
	for _, c := range []struct {
		name         string
		dangling     bool
		most, answer int
	}{{"all lead somewhere", false, 5, 40}, {"one does not", true, 5, 40}} {
		if c.dangling {
			files["on/m99.load"] = "-> ../avail/none"
		}
		root := writeTree(t, files)
		openWay(t, root)
		count := 0
		tree := &remoteTree{fakeTransport: liveTree(t, root, nil), fs: countingFS(t, &count), root: root}
		got, err := (&collector{t: bulkTree{tree}}).glob(t.Context(), "/on/*.load")
		if err != nil || len(got) != c.answer || count > c.most {
			t.Errorf("%s: %d paths with %d commands, %v", c.name, len(got), count, err)
		}
	}
}

// A file whose name begins with a dot is matched only by a pattern that names
// the dot. glob(3) of glibc 2.39 takes "\." for that and not "[.]".
func TestGlobHiddenFiles(t *testing.T) {
	root := writeTree(t, map[string]string{"etc/x/.rules.conf": "", "etc/x/a.conf": ""})
	for pattern, want := range map[string]string{`/etc/x/*.conf`: "/etc/x/a.conf", `/etc/x/.r*.conf`: "/etc/x/.rules.conf", `/etc/x/\.r*.conf`: "/etc/x/.rules.conf", `/etc/x/[.]r*.conf`: ""} {
		got, err := (&collector{t: openTree(t, root)}).glob(t.Context(), pattern)
		if err != nil || strings.Join(got, " ") != want {
			t.Errorf("%s: %v, %v, want %q", pattern, got, err, want)
		}
	}
}

func openWay(t *testing.T, root string) {
	t.Helper()
	for dir := root; dir != "/" && dir != os.TempDir(); dir = dir[:strings.LastIndexByte(dir, '/')] {
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSplitHeads(t *testing.T) {
	names, files := []string{"n1", "n2"}, []string{"/a", "/b"}
	good := "==> /a <==\nx\n\n==> /b <==\nyy"
	if got := splitHeads([]byte(good), names, files, []int{2, 2}); string(got["n1"]) != "x\n" || string(got["n2"]) != "yy" {
		t.Errorf("got %q", got)
	}
	for name, sizes := range map[string][]int{"shorter": {1, 2}, "longer": {3, 2}, "last longer": {2, 3}, "last shorter": {2, 1}} {
		if got := splitHeads([]byte(good), names, files, sizes); got != nil {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// A batch gives the same facts as reading one by one, with fewer commands,
// and never what is on the deny list.
func TestPrefetchChangesNoAnswer(t *testing.T) {
	files := debianHTTPD("Include conf-enabled/*.conf\nInclude more\n", map[string]string{"/etc/apache2/conf-enabled/key.conf": "-> ../tls.key", "/etc/apache2/tls.key": "SetEnv LEAK MARKER\n"})
	for i := 0; i < 120; i++ {
		files[fmt.Sprintf("/etc/apache2/conf-enabled/%03d.conf", i)] = fmt.Sprintf("SetEnv N%d v\n", i)
	}
	delete(files, "/etc/apache2/conf-enabled/key.conf")
	files["/etc/apache2/more/a"] = "SetEnv LAST v\n"
	root := writeTree(t, files)
	openWay(t, root)
	run := func(bulk bool) (*model.Facts, int) {
		count := 0
		rfs := countingFS(t, &count)
		tree := &remoteTree{fakeTransport: liveTree(t, root, nil), fs: rfs, root: root}
		var tr Transport = tree
		if bulk {
			tr = bulkTree{tree}
		}
		return collectOK(t, tr, httpdReq("setenv")), count
	}
	single, many := run(false)
	batch, few := run(true)
	if single.HTTPD == nil || settingText(single.HTTPD.Directives["setenv"]) != settingText(batch.HTTPD.Directives["setenv"]) || len(batch.HTTPD.Directives["setenv"]) != 121 {
		t.Errorf("single %v, batch %v", single.HTTPD, batch.HTTPD)
	}
	if few*4 > many {
		t.Errorf("%d commands in batches, %d one by one", few, many)
	}
	files["/etc/apache2/conf-enabled/key.conf"] = "-> ../tls.key"
	root = writeTree(t, files)
	openWay(t, root)
	facts, _ := run(true)
	noMarker(t, facts)
	wantUnknown(t, facts, "httpd", "deny list")
}

// bulkTree adds readMany and lookAt to a remoteTree.
type bulkTree struct{ *remoteTree }

func (b bulkTree) lookAt(ctx context.Context, paths []string) (map[string]FileInfo, []string, []string) {
	below := make([]string, len(paths))
	for i, p := range paths {
		below[i] = b.root + p
	}
	there, missing, denied := b.fs.lookAt(ctx, below)
	out := map[string]FileInfo{}
	for p, fi := range there {
		out[strings.TrimPrefix(p, b.root)] = fi
	}
	for i, p := range missing {
		missing[i] = strings.TrimPrefix(p, b.root)
	}
	for i, p := range denied {
		denied[i] = strings.TrimPrefix(p, b.root)
	}
	return out, missing, denied
}

func (b bulkTree) readMany(ctx context.Context, paths []string, max int64) map[string][]byte {
	below := make([]string, len(paths))
	for i, p := range paths {
		below[i] = b.root + p
	}
	out := map[string][]byte{}
	for p, data := range b.fs.readMany(ctx, below, max) {
		out[strings.TrimPrefix(p, b.root)] = data
	}
	return out
}
