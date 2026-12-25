package collect

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"provaset/internal/model"
)

func openLocalT(t *testing.T) *localTransport {
	t.Helper()
	tr, err := Open("local:", OpenOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return tr.(*localTransport)
}

func TestOpenTargets(t *testing.T) {
	tr := openLocalT(t)
	if tr.Kind() != model.TransportLocal || !tr.Live() || tr.ID() == "" {
		t.Errorf("local: kind %q live %v id %q", tr.Kind(), tr.Live(), tr.ID())
	}
	for _, target := range []string{"", "gopher://example", "http://127.0.0.1", "https://example.com", "ftp:x", "/etc", "localhost"} {
		_, err := Open(target, OpenOptions{})
		if !errors.Is(err, ErrUnsupportedTarget) {
			t.Errorf("Open(%q) = %v, want ErrUnsupportedTarget", target, err)
		}
	}
}

// A password typed into a target must never come back in an error message.
func TestOpenDoesNotEchoCredentials(t *testing.T) {
	for _, target := range []string{
		"ssh://root:hunter2secret@host.example.com",
		"https://user:hunter2secret@example.com/path",
		"gopher://hunter2secret@example.com",
	} {
		_, err := Open(target, OpenOptions{SSHKnownHostsFile: "/nonexistent"})
		if err == nil {
			t.Errorf("Open(%q) succeeded", target)
			continue
		}
		if strings.Contains(err.Error(), "hunter2secret") {
			t.Errorf("error echoes the credential: %v", err)
		}
	}
}

func TestLocalRunUsesArgvAndNoShell(t *testing.T) {
	tr := openLocalT(t)
	// Every shell metacharacter arrives as plain text in one argument.
	nasty := "a; echo INJECTED && `id` $(id) | cat > /dev/null 'q' \"d\" * ~ #"
	res, err := tr.Run(bg, []string{"printf", "%s", nasty}, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if string(res.Stdout) != nasty {
		t.Errorf("stdout = %q, want the argument unchanged", res.Stdout)
	}
	if res.ExitCode != 0 {
		t.Errorf("exit code %d", res.ExitCode)
	}
}

func TestLocalRunResults(t *testing.T) {
	tr := openLocalT(t)

	res, err := tr.Run(bg, []string{"false"}, 5*time.Second)
	if err != nil || res.ExitCode != 1 {
		t.Errorf("a non-zero exit must be a result: %+v, %v", res, err)
	}

	_, err = tr.Run(bg, []string{"provaset-no-such-command"}, 5*time.Second)
	if !errors.Is(err, ErrCommandNotFound) {
		t.Errorf("missing command: %v", err)
	}

	_, err = tr.Run(bg, []string{"sleep", "5"}, 150*time.Millisecond)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("timeout: %v", err)
	}

	// The environment is fixed, whatever the scanner was started with.
	t.Setenv("LC_ALL", "de_DE.UTF-8")
	t.Setenv("PROVASET_TEST_LEAK", "leak")
	res, err = tr.Run(bg, []string{"env"}, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	env := string(res.Stdout)
	if !strings.Contains(env, "LC_ALL=C\n") || !strings.Contains(env, "PATH="+commandPath+"\n") {
		t.Errorf("environment is not the fixed one:\n%s", env)
	}
	if strings.Contains(env, "PROVASET_TEST_LEAK") {
		t.Error("the scanner's environment leaked into the command")
	}
}

func TestLocalRunOutputCap(t *testing.T) {
	tr := openLocalT(t)
	res, err := tr.runCapped(bg, []string{"head", "-c", "100000", "/dev/zero"}, 1000)
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v, want ErrTooLarge", err)
	}
	if res != nil {
		t.Error("partial output was returned with the error")
	}
	res, err = tr.runCapped(bg, []string{"head", "-c", "1000", "/dev/zero"}, 1000)
	if err != nil || len(res.Stdout) != 1000 {
		t.Errorf("output at the exact cap: %v", err)
	}
}

func TestLocalRunRejectsBadArgv(t *testing.T) {
	tr := openLocalT(t)
	for _, argv := range [][]string{
		nil,
		{},
		{""},
		{"sh\n-c"},
		{"printf", "a\nb"},
		{"printf", "a\x00b"},
		{"printf", "caf\u00e9"},
		{"../bin/sh"},
		{"-rf"},
		{"a b"},
		{"sh;id"},
	} {
		if _, err := tr.Run(bg, argv, time.Second); !errors.Is(err, errInvalidArgv) {
			t.Errorf("Run(%q) = %v, want errInvalidArgv", argv, err)
		}
	}
}

func TestLocalFiles(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "a.conf")
	if err := os.WriteFile(file, []byte("hello"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("a.conf", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	tr := openLocalT(t)

	data, err := tr.ReadFile(bg, file, 5)
	if err != nil || string(data) != "hello" {
		t.Errorf("ReadFile: %q, %v", data, err)
	}
	data, err = tr.ReadFile(bg, file, 4)
	if !errors.Is(err, ErrTooLarge) || len(data) != 0 {
		t.Errorf("over the cap: %q, %v", data, err)
	}
	if _, err := tr.ReadFile(bg, filepath.Join(dir, "nope"), 10); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing file: %v", err)
	}
	if _, err := tr.ReadFile(bg, dir, 10); !errors.Is(err, errNotRegular) {
		t.Errorf("directory: %v", err)
	}
	if _, err := tr.ReadFile(bg, "relative", 10); err == nil {
		t.Error("relative path accepted")
	}
	fi, err := tr.Stat(bg, filepath.Join(dir, "link"))
	if err != nil || fi.Size != 5 || fi.Mode != 0o640 || fi.IsDir {
		t.Errorf("Stat follows links: %+v, %v", fi, err)
	}
	entries, err := tr.ReadDir(bg, dir)
	if err != nil || len(entries) != 2 || entries[0].Name != "a.conf" || !entries[1].IsSymlink {
		t.Errorf("ReadDir: %+v, %v", entries, err)
	}
	target, err := tr.ReadLink(bg, filepath.Join(dir, "link"))
	if err != nil || target != "a.conf" {
		t.Errorf("ReadLink: %q, %v", target, err)
	}
	resolved, err := tr.resolvePath(bg, filepath.Join(dir, "link"))
	wantResolved, _ := filepath.EvalSymlinks(file)
	if err != nil || resolved != wantResolved {
		t.Errorf("resolvePath: %q, %v", resolved, err)
	}
	// /proc files report size zero and are still read under the cap.
	if _, err := os.Stat("/proc/sys/kernel/ostype"); err == nil {
		data, err := tr.ReadFile(bg, "/proc/sys/kernel/ostype", 64)
		if err != nil || strings.TrimSpace(string(data)) != "Linux" {
			t.Errorf("/proc read: %q, %v", data, err)
		}
	}
}

// shellQuote must turn any byte string a transport accepts into exactly one
// shell word. A real /bin/sh is the judge: it re-reads the quoted words and
// prints them back separated by NUL.
func TestShellQuoteRoundTripsThroughARealShell(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	words := []string{
		"plain",
		"",
		"two words",
		"'",
		"''",
		"it's",
		"'; id; echo '",
		"\"; id; echo \"",
		"`id`",
		"$(id)",
		"${HOME}",
		"$HOME",
		"a;b",
		"a&&b",
		"a|b",
		"a>b",
		"a<b",
		"*",
		"?",
		"[a-z]",
		"~",
		"~root",
		"#comment",
		"!history",
		"back\\slash",
		"trailing\\",
		"%s %f",
		"{} +",
		"-n",
		"--",
		`%{NAME}\t%{EPOCH}\n`,
		"a'b\"c`d$e\\f",
		strings.Repeat("'", 50),
	}
	var all strings.Builder
	for i := 0x20; i <= 0x7e; i++ {
		all.WriteByte(byte(i))
	}
	words = append(words, all.String())

	quoted := make([]string, len(words))
	for i, w := range words {
		quoted[i] = shellQuote(w)
	}
	script := `printf '%s\0' ` + strings.Join(quoted, " ")
	out, err := exec.Command(sh, "-c", script).Output()
	if err != nil {
		t.Fatalf("sh: %v", err)
	}
	got := bytes.Split(bytes.TrimSuffix(out, []byte{0}), []byte{0})
	if len(got) != len(words) {
		t.Fatalf("the shell saw %d words, want %d: %q", len(got), len(words), got)
	}
	for i, w := range words {
		if string(got[i]) != w {
			t.Errorf("word %d: shell saw %q, want %q (quoted as %s)", i, got[i], w, quoted[i])
		}
	}
}

func TestShellCommand(t *testing.T) {
	line, err := shellCommand([]string{"systemctl", "is-enabled", "--", "cups-browsed.service"})
	if err != nil {
		t.Fatal(err)
	}
	want := `'env' 'LC_ALL=C' 'LANG=C' 'TZ=UTC' 'PATH=` + commandPath + `' 'systemctl' 'is-enabled' '--' 'cups-browsed.service'`
	if line != want {
		t.Errorf("command line:\n got %s\nwant %s", line, want)
	}
	line, err = shellCommand([]string{"stat", "-c", "%s %f", "--", "/etc/it's; id"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(line, ` 'stat' '-c' '%s %f' '--' '/etc/it'\''s; id'`) {
		t.Errorf("quote inside an argument: %s", line)
	}
	// Anything that could end the line or hide bytes is refused before it
	// is quoted.
	for _, argv := range [][]string{
		{"cat", "a\nid"},
		{"cat", "a\rid"},
		{"cat", "a\x00"},
		{"cat", "a\x1b[0m"},
		{"cat", "\xff\xfe"},
		{"cat;id"},
		{"cat", strings.Repeat("a", maxArgLen+1)},
		append([]string{"cat"}, make([]string, maxArgs)...),
	} {
		if _, err := shellCommand(argv); !errors.Is(err, errInvalidArgv) {
			t.Errorf("shellCommand(%.40q) = %v, want errInvalidArgv", argv, err)
		}
	}
}

func TestCapBuffer(t *testing.T) {
	called := 0
	b := &capBuffer{limit: 10, onOver: func() { called++ }}
	if n, err := b.Write([]byte("12345")); n != 5 || err != nil {
		t.Fatal(n, err)
	}
	if n, err := b.Write([]byte("67890")); n != 5 || err != nil {
		t.Fatal(n, err)
	}
	if _, err := b.Write([]byte("x")); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("write past the limit: %v", err)
	}
	if _, err := b.Write([]byte("y")); !errors.Is(err, ErrTooLarge) {
		t.Fatal("write after overflow accepted")
	}
	if called != 1 || !b.Over() || string(b.Bytes()) != "1234567890" {
		t.Errorf("called %d over %v bytes %q", called, b.Over(), b.Bytes())
	}
}

// Collecting from the machine the tests run on. What it has is not known in
// advance, so the test checks the rules, not the values: the document is
// valid, and every requested fact is collected or listed as unknown.
func TestCollectLocalSmoke(t *testing.T) {
	tr := openLocalT(t)
	reqs := []model.FactRequest{
		fileReq("/etc/hostname"),
		fileReq("/etc/provaset-test-does-not-exist"),
		kvReq("/etc/provaset-test-does-not-exist.conf", model.KVEquals),
		sysctlReq("kernel.ostype"),
		sysctlReq("kernel.provaset_no_such_key"),
		procReq("provaset-no-such-process"),
		listenersReq,
	}
	facts := collectOK(t, tr, reqs...)
	if facts.Target.Transport != model.TransportLocal || facts.Target.ID != tr.ID() {
		t.Errorf("target = %+v", facts.Target)
	}
	if f, ok := facts.File["/etc/provaset-test-does-not-exist"]; !ok || f.Exists {
		t.Errorf("missing file = %+v (present %v)", f, ok)
	}
	if m, ok := facts.KV["/etc/provaset-test-does-not-exist.conf"]; !ok || len(m) != 0 {
		t.Errorf("kv of a missing file = %v (present %v)", m, ok)
	}
	if _, err := os.Stat("/proc/sys/kernel/ostype"); err == nil {
		if facts.Sysctl["kernel.ostype"] != "Linux" {
			t.Errorf("sysctl kernel.ostype = %q, unknown %v", facts.Sysctl["kernel.ostype"], facts.Unknown)
		}
		if _, ok := facts.Sysctl["kernel.provaset_no_such_key"]; ok || facts.IsUnknown("sysctl.kernel.provaset_no_such_key") {
			t.Error("a sysctl key that does not exist must be known and absent")
		}
	}
	if p, ok := facts.Proc["provaset-no-such-process"]; ok && p.Running {
		t.Error("a process that does not exist is reported as running")
	}
	t.Logf("local: os %+v, %d packages, %d listeners, unknown %v", facts.OS, len(facts.Pkg), len(facts.Listeners), facts.Unknown)
}

// A large file is copied as a stream when the transport's files are local,
// and through ReadFile otherwise. Both refuse a file over the cap and leave
// nothing behind that looks complete.
func TestCopyToLocal(t *testing.T) {
	root := writeTree(t, map[string]string{"var/lib/rpm/Packages": strings.Repeat("x", 3000)})
	for name, tr := range map[string]Transport{
		"rootfs": openTree(t, root),
		"local":  openLocalT(t),
		"plain":  plainTransport{openTree(t, root)},
	} {
		t.Run(name, func(t *testing.T) {
			src := "/var/lib/rpm/Packages"
			if name == "local" {
				src = filepath.Join(root, "var/lib/rpm/Packages")
			}
			c := &collector{t: tr, facts: &model.Facts{}}
			dst := filepath.Join(t.TempDir(), "copy")
			if err := c.copyToLocal(bg, src, dst, 3000); err != nil {
				t.Fatal(err)
			}
			if data, _ := os.ReadFile(dst); len(data) != 3000 {
				t.Errorf("copied %d bytes", len(data))
			}
			if fi, _ := os.Stat(dst); fi.Mode().Perm() != 0o600 {
				t.Errorf("copy has mode %v", fi.Mode().Perm())
			}
			if err := c.copyToLocal(bg, src, filepath.Join(t.TempDir(), "copy"), 2999); !errors.Is(err, ErrTooLarge) {
				t.Errorf("over the cap: %v", err)
			}
			if err := c.copyToLocal(bg, src+".missing", filepath.Join(t.TempDir(), "copy"), 3000); !isNotExist(err) {
				t.Errorf("missing source: %v", err)
			}
			if err := c.copyToLocal(bg, "/etc/ssl/private/db.key", filepath.Join(t.TempDir(), "copy"), 3000); !errors.Is(err, errDenied) {
				t.Errorf("denied source: %v", err)
			}
		})
	}
}
