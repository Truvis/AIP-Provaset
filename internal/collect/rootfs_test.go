package collect

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"provaset/internal/model"
)

var bg = context.Background()

func TestRootfsBasics(t *testing.T) {
	tr := openFixture(t, "debian12")
	if tr.Kind() != model.TransportRootfs || tr.Live() {
		t.Fatalf("kind %q live %v", tr.Kind(), tr.Live())
	}
	if !filepath.IsAbs(tr.ID()) || !strings.HasSuffix(tr.ID(), "debian12") {
		t.Errorf("ID = %q", tr.ID())
	}
	_, err := tr.Run(bg, []string{"id"}, time.Second)
	if !errors.Is(err, ErrOffline) {
		t.Errorf("Run on a rootfs: %v, want ErrOffline", err)
	}
	if err := tr.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	if err := tr.Close(); err != nil {
		t.Errorf("second Close: %v", err)
	}
}

func TestOpenRootfsRejectsBadRoots(t *testing.T) {
	file := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(file, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"rootfs:", "rootfs:" + file, "rootfs:" + filepath.Join(t.TempDir(), "missing")} {
		if tr, err := Open(target, OpenOptions{}); err == nil {
			tr.Close()
			t.Errorf("Open(%q) succeeded", target)
		}
	}
}

// Links are followed the way a process chrooted into the image would follow
// them: an absolute target starts at the image root.
func TestRootfsFollowsLinksInsideTheRoot(t *testing.T) {
	tr := openFixture(t, "debian12")

	// /etc/os-release -> ../usr/lib/os-release (relative)
	data, err := tr.ReadFile(bg, "/etc/os-release", 4096)
	if err != nil || !strings.Contains(string(data), "ID=debian") {
		t.Fatalf("relative link: %q, %v", data, err)
	}
	// wants link -> /lib/systemd/system/... (absolute), and /lib -> usr/lib
	data, err = tr.ReadFile(bg, "/etc/systemd/system/multi-user.target.wants/cups-browsed.service", 4096)
	if err != nil || !strings.Contains(string(data), "cups-browsed") {
		t.Fatalf("absolute link through a relative directory link: %q, %v", data, err)
	}
	resolved, err := tr.resolvePath(bg, "/etc/systemd/system/multi-user.target.wants/cups-browsed.service")
	if err != nil || resolved != "/usr/lib/systemd/system/cups-browsed.service" {
		t.Errorf("resolvePath = %q, %v", resolved, err)
	}
	target, err := tr.ReadLink(bg, "/etc/systemd/system/telnet.service")
	if err != nil || target != "/dev/null" {
		t.Errorf("ReadLink = %q, %v", target, err)
	}
	// The link target is stored as written, even through a linked parent.
	// /lib is a link to usr/lib, so "/lib/.." is /usr, as the kernel reads
	// it.
	target, err = tr.ReadLink(bg, "/lib/../../etc/nginx/sites-enabled/default")
	if err != nil || target != "/etc/nginx/sites-available/default" {
		t.Errorf("ReadLink through a parent link = %q, %v", target, err)
	}
	if _, err := tr.ReadLink(bg, "/etc/nginx/nginx.conf"); err == nil {
		t.Error("ReadLink of a regular file succeeded")
	}
	fi, err := tr.Stat(bg, "/lib/systemd/system")
	if err != nil || !fi.IsDir {
		t.Errorf("Stat through a directory link: %+v, %v", fi, err)
	}
	// A link to /dev/null inside an image has no target: not there.
	if _, err := tr.Stat(bg, "/etc/systemd/system/telnet.service"); !isNotExist(err) {
		t.Errorf("Stat of a dangling link: %v, want not exist", err)
	}
}

func TestRootfsReadDir(t *testing.T) {
	tr := openFixture(t, "debian12")
	entries, err := tr.ReadDir(bg, "/etc/systemd/system")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]DirEntry{}
	var names []string
	for _, e := range entries {
		got[e.Name] = e
		names = append(names, e.Name)
	}
	if !got["multi-user.target.wants"].IsDir || got["multi-user.target.wants"].IsSymlink {
		t.Errorf("wants directory: %+v", got["multi-user.target.wants"])
	}
	if !got["sshd.service"].IsSymlink || got["sshd.service"].IsDir {
		t.Errorf("alias link: %+v", got["sshd.service"])
	}
	for i := 1; i < len(names); i++ {
		if names[i-1] >= names[i] {
			t.Errorf("not sorted: %v", names)
		}
	}
	if _, err := tr.ReadDir(bg, "/etc/nginx/nginx.conf"); !errors.Is(err, syscall.ENOTDIR) {
		t.Errorf("ReadDir of a file: %v", err)
	}
	if _, err := tr.ReadDir(bg, "/nope"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("ReadDir of a missing directory: %v", err)
	}
}

// The heart of the rootfs transport: no path and no link may reach a file
// outside the root. A secret file sits next to the root, and every way of
// naming it from inside must fail without returning its content.
func TestRootfsSymlinkCannotEscape(t *testing.T) {
	base := t.TempDir()
	const secret = "OUTSIDE-SECRET-CONTENT"
	outside := filepath.Join(base, "outside.txt")
	if err := os.WriteFile(outside, []byte(secret), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(base, "outdir"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(base, "outdir", "inner.txt"), []byte(secret), 0o644); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(base, "root")
	mk := func(rel, target string) {
		full := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, full); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(root, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "etc", "inside.conf"), []byte("inside"), 0o644); err != nil {
		t.Fatal(err)
	}
	mk("etc/rel-escape", "../../outside.txt")                                                // relative, climbs out
	mk("etc/deep-escape", "../../../../../../../../../../"+strings.TrimPrefix(outside, "/")) // climbs to the real root
	mk("etc/abs-escape", outside)                                                            // absolute path on the scanner's machine
	mk("etc/dir-escape", "../..")                                                            // directory link to above the root
	mk("etc/abs-dir-escape", base)                                                           // absolute directory link
	mk("etc/chain-a", "chain-b")                                                             // chain that ends outside
	mk("etc/chain-b", "../../outdir/inner.txt")
	mk("etc/loop-a", "loop-b")
	mk("etc/loop-b", "loop-a")
	mk("etc/ok-link", "/etc/inside.conf")

	tr := openTree(t, root)
	attempts := []string{
		"/etc/rel-escape",
		"/etc/deep-escape",
		"/etc/abs-escape",
		"/etc/dir-escape/outside.txt",
		"/etc/dir-escape/outdir/inner.txt",
		"/etc/abs-dir-escape/outside.txt",
		"/etc/chain-a",
		"/../outside.txt",
		"/etc/../../outside.txt",
		"/../../../../../../../.." + outside,
		outside,
	}
	for _, p := range attempts {
		data, err := tr.ReadFile(bg, p, 1<<20)
		if err == nil || strings.Contains(string(data), secret) {
			t.Errorf("ReadFile(%q) returned %q, %v: content from outside the root", p, data, err)
		}
		if len(data) != 0 {
			t.Errorf("ReadFile(%q) returned data with an error", p)
		}
		if fi, err := tr.Stat(bg, p); err == nil {
			t.Errorf("Stat(%q) = %+v: found a file outside the root", p, fi)
		}
		if resolved, err := tr.resolvePath(bg, p); err == nil {
			t.Errorf("resolvePath(%q) = %q, expected an error", p, resolved)
		}
	}
	// A directory link that climbs out lands on the root itself, so the
	// listing is the root's, never the parent's.
	entries, err := tr.ReadDir(bg, "/etc/dir-escape")
	if err != nil {
		t.Fatalf("ReadDir through a clamped link: %v", err)
	}
	for _, e := range entries {
		if e.Name == "outside.txt" || e.Name == "outdir" || e.Name == "root" {
			t.Errorf("ReadDir listed %q from outside the root", e.Name)
		}
	}
	if _, err := tr.ReadDir(bg, "/etc/abs-dir-escape"); err == nil {
		t.Error("ReadDir followed an absolute link out of the root")
	}
	// Loops end with an error instead of hanging.
	if _, err := tr.ReadFile(bg, "/etc/loop-a", 100); !errors.Is(err, errSymlinkLoop) {
		t.Errorf("loop: %v", err)
	}
	// The same mechanism still serves links that stay inside.
	if data, err := tr.ReadFile(bg, "/etc/ok-link", 100); err != nil || string(data) != "inside" {
		t.Errorf("inside link: %q, %v", data, err)
	}
	// And the collectors built on top report unknown or absent, never the
	// outside content.
	facts := collectOK(t, tr, kvReq("/etc/rel-escape", model.KVSpace), kvReq("/etc/abs-escape", model.KVSpace),
		fileReq("/etc/rel-escape"), fileReq("/etc/dir-escape"))
	doc := string(checkFactsSchema(t, facts))
	if strings.Contains(doc, "OUTSIDE") {
		t.Errorf("facts contain content from outside the root: %s", doc)
	}
	if f := facts.File["/etc/rel-escape"]; f.Exists {
		t.Errorf("file fact for an escaping link: %+v", f)
	}
}

func TestRootfsRejectsBadPaths(t *testing.T) {
	tr := openFixture(t, "debian12")
	for _, p := range []string{"", "etc/os-release", "./etc/os-release", "/etc/os-release\x00.conf"} {
		if _, err := tr.ReadFile(bg, p, 100); err == nil {
			t.Errorf("ReadFile(%q) succeeded", p)
		}
		if _, err := tr.Stat(bg, p); err == nil {
			t.Errorf("Stat(%q) succeeded", p)
		}
	}
}

func TestRootfsSizeCapReturnsNoData(t *testing.T) {
	root := writeTree(t, map[string]string{"etc/big.conf": strings.Repeat("k v\n", 1000)})
	tr := openTree(t, root)
	data, err := tr.ReadFile(bg, "/etc/big.conf", 100)
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v, want ErrTooLarge", err)
	}
	if len(data) != 0 {
		t.Errorf("%d bytes of a file over the cap were returned", len(data))
	}
	if data, err := tr.ReadFile(bg, "/etc/big.conf", 4000); err != nil || len(data) != 4000 {
		t.Errorf("read at the exact cap: %d bytes, %v", len(data), err)
	}
}

// A FIFO or a directory where a file is expected is refused at once. Reading
// a FIFO would block for ever.
func TestRootfsReadsOnlyRegularFiles(t *testing.T) {
	root := writeTree(t, map[string]string{"etc/dir/": "", "etc/f": "x"})
	fifo := filepath.Join(root, "etc", "fifo")
	if err := syscall.Mkfifo(fifo, 0o644); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	tr := openTree(t, root)
	done := make(chan error, 1)
	go func() {
		_, err := tr.ReadFile(bg, "/etc/fifo", 100)
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, errNotRegular) {
			t.Errorf("FIFO: %v, want errNotRegular", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("reading a FIFO blocked")
	}
	if _, err := tr.ReadFile(bg, "/etc/dir", 100); !errors.Is(err, errNotRegular) {
		t.Errorf("directory: %v, want errNotRegular", err)
	}
	facts := collectOK(t, tr, kvReq("/etc/fifo", model.KVSpace))
	wantUnknown(t, facts, "kv./etc/fifo", "not a regular file")
}

func TestRootfsCancelledContext(t *testing.T) {
	tr := openFixture(t, "debian12")
	ctx, cancel := context.WithCancel(bg)
	cancel()
	if _, err := tr.ReadFile(ctx, "/etc/os-release", 100); !errors.Is(err, context.Canceled) {
		t.Errorf("ReadFile: %v", err)
	}
	if _, err := Collect(ctx, tr, nil); !errors.Is(err, context.Canceled) {
		t.Errorf("Collect: %v", err)
	}
}

// Snaps are named and not read, on a disk and on a machine that runs.
func TestSnaps(t *testing.T) {
	files := baseSystem(map[string]string{"/var/lib/snapd/snaps/partial/.keep": "", "/var/lib/snapd/snaps/README": ""})
	for _, name := range []string{"firefox_5091", "firefox_5134", "core22_1748", "snapd_23545", "lxd_31333", "bare_5", "gnome-42-2204_202", "nextcloud_4711"} {
		files["/var/lib/snapd/snaps/"+name+".snap"] = "hsqs"
	}
	facts := collectOK(t, openTree(t, writeTree(t, files)))
	if _, err := Last(t.Context(), openTree(t, writeTree(t, files)), facts, nil); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(facts.Snaps, []string{"firefox", "nextcloud"}) {
		t.Errorf("snaps %v", facts.Snaps)
	}
	if _, err := Last(t.Context(), openTree(t, writeTree(t, baseSystem(nil))), facts, nil); err != nil || facts.Snaps != nil {
		t.Errorf("without snapd: %v, %v", facts.Snaps, err)
	}
}
