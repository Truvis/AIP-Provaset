package collect

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"provaset/internal/model"
)

func TestKindOfFile(t *testing.T) {
	for file, want := range map[string]lookKind{
		"/usr/bin/git": kindProgram, "/bin/tar": kindProgram, "/usr/sbin/nginx": kindProgram, "/usr/libexec/realmd": kindProgram, "/usr/lib/git-core/git-daemon": kindProgram, "/usr/games/x": kindProgram, "/opt/maker/server": kindProgram,
		"/usr/bin/python3.13": kindProgram, "/usr/bin/vim.basic": kindProgram, "/usr/bin/unit.sh": kindProgram,
		"/usr/lib/x86_64-linux-gnu/libssl.so.3": kindLibrary, "/lib/x86_64-linux-gnu/libc.so.6": kindLibrary, "/usr/lib64/libz.so.1.3.1": kindLibrary, "/usr/lib/libx.so": kindLibrary,
		"/usr/lib/x86_64-linux-gnu/security/pam_ldap.so": kindModule, "/usr/lib/apache2/modules/mod_wsgi.so": kindModule, "/usr/lib/python3/dist-packages/x.cpython-313-x86_64-linux-gnu.so": kindModule, "/usr/lib/x86_64-linux-gnu/perl5/5.40/auto/Net/SSLeay/SSLeay.so": kindModule,
		"/usr/lib/python3/dist-packages/django/urls/base.py": kindCode, "/usr/share/perl5/Mail/SpamAssassin.pm": kindCode, "/usr/share/wordpress/wp-login.php": kindCode, "/usr/share/javascript/jquery/jquery.js": kindCode, "/usr/share/java/log4j.jar": kindCode,
		"/usr/lib/rabbitmq/lib/rabbitmq_server-4.0/ebin/rabbit.beam": kindCode, "/usr/lib/cgi-bin/awstats.pl": kindCode, "/usr/share/vim/vim91/autoload/zip.vim": kindCode,
		"/usr/share/zoneinfo/Europe/Berlin": kindData, "/usr/lib/locale/C.utf8": kindData, "/usr/lib/tmpfiles.d/x.conf": kindData, "/etc/vim/vimrc": kindConfig,
		"/usr/share/doc/git/copyright": kindNothing, "/usr/share/man/man1/git.1.gz": kindNothing, "/usr/include/zlib.h": kindNothing, "/usr/lib/x86_64-linux-gnu/libz.a": kindNothing, "/usr/share/locale/de/LC_MESSAGES/git.mo": kindNothing,
	} {
		if got := kindOfFile(file); got != want {
			t.Errorf("%s: %d, want %d", file, got, want)
		}
	}
}

const testNow = testBoot + 8_640_000 // see /proc/uptime of aServer

// aDisk answers for a machine with some packages whose files were used at some times. times
// are seconds before now, with the seconds after which the file was read for the first time.
func aDisk(mountinfo string, lines ...string) []scriptedAnswer {
	return []scriptedAnswer{
		{pattern: `^head .* /proc/self/mountinfo`, out: "==> /proc/self/mountinfo <==\n" + mountinfo + "\n\n==> /proc/self/status <==\nCapEff:\t000001ffffffffff\n\n==> /proc/uptime <==\n8640000.10 1.0\n"},
		{pattern: `^find -H /usr/local/sbin .* -print$`, out: "/usr/bin/find\n/bin/find\n/usr/bin/sh\n/bin/sh\n/usr/bin/ls\n/bin/ls\n/usr/bin/cat\n/bin/cat\n/usr/bin/git\n/bin/git\n"},
		{pattern: `-exec awk -v a=.*want\[w\[i\]\]=1\}function out`, out: "> git\n/usr/bin/git\n/usr/lib/git-core/git-daemon\n> python3-django\n/usr/lib/python3/dist-packages/django/urls/base.py\n/usr/lib/python3/dist-packages/django/urls/conf.py\n> libxml2\n/lib/x86_64-linux-gnu/libxml2.so.2\n"},
		{pattern: `^find -H .* -atime `, out: strings.Join(lines, "\n") + "\n"},
		{pattern: `^find -L `, exit: 1},
	}
}

func readAt(ago, after int64, file string) string {
	at := testNow - ago
	return fmt.Sprintf("%d.5000000000 %d.2000000000 %s", at, at-after, file)
}

// The times of the last access say whether anybody has used a file, also one of a script
// language, when it is certain that the machine keeps them.
func TestLastAccess(t *testing.T) {
	const hour, root = 3600, "28 1 254:1 / / rw,relatime shared:1 - ext4 /dev/vda1 rw,errors=remount-ro"
	proof := readAt(5*hour, 90*day, "/usr/bin/find")
	for what, c := range map[string]struct {
		mounts string
		lines  []string
		told   string            // the packages of which something is known
		used   map[string]string // and those that were used, with the file
	}{
		"nobody has used anything for weeks":                             {root, []string{proof}, "git libxml2 python3-django", nil},
		"git yesterday":                                                  {root, []string{proof, readAt(30*hour, 90*day, "/usr/bin/git")}, "git libxml2 python3-django", map[string]string{"git": "git"}},
		"a program of git that is not in the path":                       {root, []string{proof, readAt(3*day, 90*day, "/usr/lib/git-core/git-daemon")}, "git libxml2 python3-django", map[string]string{"git": "git-daemon"}},
		"a compiled file of Python":                                      {root, []string{proof, readAt(hour, day, "/usr/lib/python3/dist-packages/django/urls/__pycache__/conf.cpython-313.pyc")}, "git libxml2 python3-django", map[string]string{"python3-django": "conf.cpython-313.pyc"}},
		"the old name of a directory":                                    {root, []string{proof, readAt(hour, day, "/usr/lib/x86_64-linux-gnu/libxml2.so.2")}, "git libxml2 python3-django", map[string]string{"libxml2": "libxml2.so.2"}},
		"read by ldconfig on the day of the installation, nine days ago": {root, []string{proof, readAt(9*day, 60, "/usr/lib/x86_64-linux-gnu/libxml2.so.2")}, "git libxml2 python3-django", nil},
		"the same, two days ago":                                         {root, []string{proof, readAt(2*day, 60, "/usr/lib/x86_64-linux-gnu/libxml2.so.2")}, "git libxml2 python3-django", map[string]string{"libxml2": "libxml2.so.2"}},
		"never read since it was installed":                              {root, []string{proof, fmt.Sprintf("%d.1000000000 %d.2000000000 /usr/bin/git", testNow-hour, testNow-hour)}, "git libxml2 python3-django", nil},
		"read in the second of the installation":                         {root, []string{proof, fmt.Sprintf("%d.3000000000 %d.2000000000 /usr/bin/git", testNow-hour, testNow-hour)}, "git libxml2 python3-django", map[string]string{"git": "git"}},

		"the program that runs now was not used: the times stand still": {root, []string{readAt(3*day, 90*day, "/usr/bin/find")}, "", nil},
		"the program that runs now is not in the answer":                {root, []string{readAt(hour, day, "/usr/bin/git")}, "", nil},
		"mounted with noatime":           {strings.Replace(root, "relatime", "noatime", 1), []string{proof}, "", nil},
		"mounted for reading":            {strings.Replace(root, "rw,relatime", "ro,relatime", 1), []string{proof}, "", nil},
		"the layers of a container":      {strings.Replace(root, "ext4", "overlay", 1), []string{proof}, "", nil},
		"only a part of the disk tells":  {root + "\n30 28 254:2 / /usr/lib/python3 rw,noatime shared:1 - ext4 /dev/vda2 rw", []string{proof}, "git libxml2", nil},
		"a line that nobody understands": {root, []string{proof, "x y /usr/bin/git"}, "", nil},
	} {
		r := Running(context.Background(), before(aDisk(c.mounts, c.lines...)...), debianWith("git", "python3-django", "libxml2"), []string{"git", "python3-django", "libxml2"})
		var told []string
		for _, name := range sortedKeys(r.Looks) {
			x := r.Looks[name]
			if x.Told {
				told = append(told, name)
			}
			if !x.LastUsed.IsZero() && x.LastFile != c.used[name] || x.LastUsed.IsZero() && c.used[name] != "" {
				t.Errorf("%s: %s was used with %q on %v, want %q", what, name, x.LastFile, x.LastUsed, c.used[name])
			}
		}
		if got := strings.Join(told, " "); got != c.told {
			t.Errorf("%s: it tells about %q, want %q", what, got, c.told)
		}
	}
}

// The search stays in the directories of the packages. One file at the top of the disk in a
// list made it read everything, with /proc and the disks of containers.
func TestFewerDirectories(t *testing.T) {
	var dirs []string
	for i := range 200 {
		dirs = append(dirs, fmt.Sprintf("/usr/share/p%d/a/b", i), fmt.Sprintf("/usr/lib/p%d", i))
	}
	dirs = append(dirs, "/var/lib/one/two", "/var/lib/docker-compose/three", "/opt/maker/app/lib/x/y")
	if got, want := fewer(dirs, maxRoots), []string{"/opt/maker/app/lib/x", "/usr/lib", "/usr/share", "/var/lib/docker-compose/three", "/var/lib/one/two"}; !slices.Equal(got, want) {
		t.Errorf("%q, want %q", got, want)
	}
	answers := aDisk("28 1 254:1 / / rw,relatime shared:1 - ext4 /dev/vda1 rw", readAt(60, day, "/usr/bin/find"))
	answers[2].out = "> git\n/lib64\n/usr/bin/git\n/srv\n/var/mail\n/var/lib/git\n"
	s := before(answers...)
	if x := Running(context.Background(), s, debianWith("git"), []string{"git"}).Looks["git"]; !x.Told {
		t.Errorf("%+v", x)
	}
	for _, c := range s.calls {
		if strings.Contains(c, "-atime") && (strings.Contains(c, " / ") || !strings.HasPrefix(c, "find -H /usr/bin -maxdepth 1 ")) {
			t.Errorf("it looks everywhere: %s", c)
		}
	}
}

// What find could not look at can be a file that somebody has used.
func TestLastAccessIncomplete(t *testing.T) {
	answers := aDisk("28 1 254:1 / / rw,relatime shared:1 - ext4 /dev/vda1 rw", readAt(60, day, "/usr/bin/find"))
	for _, stderr := range []string{"find: '/usr/lib/git-core': Permission denied\n", "find: unrecognized: -printf\n"} {
		bad := slices.Clone(answers)
		bad[3].stderr, bad[3].exit = stderr, 1
		r := Running(context.Background(), before(bad...), debianWith("git"), []string{"git"})
		if r.Looks["git"].Told {
			t.Errorf("%s: it tells something", stderr)
		}
	}
	s := before(answers...)
	if Running(context.Background(), s, debianWith("git"), []string{"git"}); !slices.ContainsFunc(s.calls, func(c string) bool { return strings.Contains(c, "-atime -101 ") }) {
		t.Errorf("a script runs since the machine started 100 days ago, and can have read a file then:\n%s", strings.Join(slices.DeleteFunc(s.calls, func(c string) bool { return !strings.Contains(c, "-atime") }), "\n"))
	}
}

func TestFilesOfOtherManagers(t *testing.T) {
	facts := func(manager string) *model.Facts {
		return &model.Facts{OS: &model.OSFact{ID: "x"}, Pkg: map[string]model.PkgFact{"curl": {Version: "1", Manager: manager}, "libcurl": {Version: "1", Manager: manager}, "openssl-libs": {Version: "1", Manager: manager}}}
	}
	check := func(f *model.Facts, r *model.RunningFact) {
		t.Helper()
		if x := r.Looks["curl"]; !x.Read || !x.Programs || x.Libraries {
			t.Errorf("curl: %+v", x)
		}
		if x := r.Looks["libcurl"]; !x.Read || x.Programs || !x.Libraries {
			t.Errorf("libcurl: %+v", x)
		}
		soname := f.Depends["curl"]
		if len(soname) == 0 || !slices.Contains(f.Depends[soname[len(soname)-1]], "libcurl") {
			t.Errorf("curl needs %v, and %v stand for it", soname, f.Depends)
		}
	}
	f := facts(model.ManagerRPM)
	check(f, Running(context.Background(), before(
		scriptedAnswer{pattern: `^rpm -qa --qf \[R`, out: "R\tcurl\trpmlib(CompressedFileNames)\nR\tcurl\tlibcurl.so.4()(64bit)\nP\tlibcurl\tlibcurl\nP\tlibcurl\tlibcurl.so.4()(64bit)\n"},
		scriptedAnswer{pattern: `^rpm -q --qf .* curl libcurl$`, out: "> curl\n/usr/bin/curl\n/usr/share/doc/curl\n> libcurl\n/usr/lib64/libcurl.so.4\n"},
	), f, []string{"curl", "libcurl"}))

	f = facts(model.ManagerAPK)
	db := "P:curl\nV:1\nD:ca-certificates so:libcurl.so.4\nF:usr/bin\nR:curl\n\nP:libcurl\nV:1\np:so:libcurl.so.4=4.8.0\nF:usr/lib\nR:libcurl.so.4\na:0:0:777\n"
	check(f, Running(context.Background(), before(
		scriptedAnswer{pattern: `^stat -L -c %s %f -- /lib/apk/db/installed`, out: fmt.Sprintf("%d 81a4\n", len(db))},
		scriptedAnswer{pattern: `^head .*/lib/apk/db/installed`, out: db},
	), f, []string{"curl", "libcurl"}))
}

// The packages that stand for a name that no package has are found through it.
func TestDpkgDepends(t *testing.T) {
	needs := map[string][]string{}
	text := "Package: nginx\nStatus: install ok installed\nVersion: 1\nPre-Depends: init-system-helpers\nDepends: libssl3 (>= 3), libc6 | libc6-udeb, python3:any\n\nPackage: libssl3t64\nStatus: install ok installed\nVersion: 3\nProvides: libssl3 (= 3.5), libssl-x\n"
	if err := parseDpkg(strings.NewReader(text), map[string]model.PkgFact{}, needs); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(needs["nginx"], []string{"init-system-helpers", "libssl3", "libc6", "libc6-udeb", "python3"}) || !slices.Equal(needs["libssl3"], []string{"libssl3t64"}) {
		t.Errorf("%v", needs)
	}
}

// The condition for find is asked of a real find: a file that was read in the second in which
// it came, an hour, a day or a year later is found, and one that nobody has read is not.
func TestFindsFilesThatWereRead(t *testing.T) {
	out, err := exec.Command("find", "--version").Output()
	if err != nil || !strings.Contains(string(out), "GNU") {
		t.Skip("there is no find of GNU")
	}
	dir := t.TempDir()
	want := ""
	for i, after := range []time.Duration{-time.Hour, -time.Second, 5 * time.Millisecond, time.Hour, 24 * time.Hour, 24*time.Hour + time.Second, 300 * time.Hour} {
		f := filepath.Join(dir, strconv.Itoa(i))
		if err := os.WriteFile(f, nil, 0o644); err != nil {
			t.Fatal(err)
		}
		for range 3 { // setting the time of the access changes that of the last change
			fi, err := os.Stat(f)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Chtimes(f, time.Unix(0, fi.Sys().(*syscall.Stat_t).Ctim.Nano()).Add(after), fi.ModTime()); err != nil {
				t.Fatal(err)
			}
		}
		if after > 0 {
			want += strconv.Itoa(i)
		}
	}
	r := &runLook{c: &collector{t: newScript(scriptedAnswer{pattern: ".", out: ""}), live: true, facts: debianWith()}, ctx: context.Background(), boot: testBoot, bins: map[string][]string{"find": {"/usr/bin/find"}}, lists: map[string]*packageFiles{"x": {files: []string{"/usr/bin/x"}}}}
	r.lastAccess(map[string][]byte{uptimeFile: []byte("100 1"), ownMountsFile: []byte("28 1 254:1 / / rw,relatime shared:1 - ext4 /dev/vda1 rw")})
	argv := r.c.t.(*scripted).calls[0]
	at := strings.Index(argv, "( -used")
	args := append([]string{dir, "-type", "f"}, strings.Fields(argv[at:strings.Index(argv, " -printf")])...)
	got, err := exec.Command("find", append(args, "-printf", "%f\\n")...).Output()
	names := strings.Fields(string(got))
	slices.Sort(names)
	if err != nil || strings.Join(names, "") != want {
		t.Errorf("%v: %q, want %q", err, names, want)
	}
}
