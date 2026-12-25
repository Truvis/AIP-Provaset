package collect

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"provaset/internal/model"
)

// unprivilegedFS is the remoteFS of ssh and docker targets with an account
// that is not root: the same tools, run as uid 65534 on this machine.
func unprivilegedFS(t *testing.T) remoteFS {
	t.Helper()
	for _, tool := range []string{"stat", "head", "readlink"} {
		if _, err := lookCommand(tool); err != nil {
			t.Skipf("%s is not installed", tool)
		}
	}
	return remoteFS{run: func(ctx context.Context, argv []string, _ time.Duration, _ int64) (*CommandResult, error) {
		cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
		cmd.Env = []string{"LC_ALL=C", "PATH=" + commandPath}
		cmd.Dir = "/"
		if os.Getuid() == 0 {
			cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
		}
		var stdout, stderr strings.Builder
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err := cmd.Run()
		var exit *exec.ExitError
		if err != nil && !errors.As(err, &exit) {
			return nil, err
		}
		return &CommandResult{Stdout: []byte(stdout.String()), Stderr: []byte(stderr.String()), ExitCode: cmd.ProcessState.ExitCode()}, nil
	}}
}

// remoteTree is a live target whose files are read through a remoteFS below
// a directory of this machine.
type remoteTree struct {
	*fakeTransport
	fs   remoteFS
	root string
}

func (r *remoteTree) ReadFile(ctx context.Context, p string, max int64) ([]byte, error) {
	return r.fs.ReadFile(ctx, r.root+p, max)
}
func (r *remoteTree) Stat(ctx context.Context, p string) (FileInfo, error) {
	return r.fs.Stat(ctx, r.root+p)
}
func (r *remoteTree) resolvePath(ctx context.Context, p string) (string, error) {
	resolved, err := r.fs.resolvePath(ctx, r.root+p)
	return strings.TrimPrefix(resolved, r.root), err
}

// A path in a directory the account cannot enter is unknown. "Does not
// exist" would be a known answer, and a condition that guards an optional key
// would call the host not exposed.
func TestPathInAClosedDirectoryIsUnknown(t *testing.T) {
	root := writeTree(t, map[string]string{
		"etc/os-release":              "ID=debian\nVERSION_ID=12\n",
		"etc/exampled/exampled.conf":  "remote_admin = on\n",
		"etc/open/there.conf":         "a = 1\n",
		"etc/open/dangling.conf":      "-> /nonexistent/x",
		"etc/open/into-closed.conf":   "-> ../exampled/exampled.conf",
		"etc/open/file-not-dir/x.txt": "x",
	})
	// The temporary directory of a test is closed to other accounts on some
	// systems. Open the way down to the tree.
	for dir := root; dir != "/" && dir != os.TempDir(); dir = filepath.Dir(dir) {
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	closed := filepath.Join(root, "etc/exampled")
	if err := os.Chmod(closed, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(closed, 0o755) })

	rfs := unprivilegedFS(t)
	if _, err := rfs.Stat(t.Context(), root+"/etc/os-release"); err != nil {
		t.Skipf("the test account cannot reach the temporary directory: %v", err)
	}
	for p, want := range map[string]error{
		"/etc/exampled/exampled.conf":     fs.ErrPermission,
		"/etc/open/into-closed.conf":      fs.ErrPermission,
		"/etc/open/nope/nope.conf":        fs.ErrNotExist,
		"/etc/open/dangling.conf":         fs.ErrNotExist,
		"/etc/open/there.conf/child.conf": syscall.ENOTDIR,
	} {
		if got, err := rfs.resolvePath(t.Context(), root+p); !errors.Is(err, want) {
			t.Errorf("resolvePath(%s) = %q, %v, want %v", p, got, err, want)
		}
	}

	tr := &remoteTree{fakeTransport: liveTree(t, root, nil), fs: rfs, root: root}
	secret, link := "/etc/exampled/exampled.conf", "/etc/open/into-closed.conf"
	missing, there := "/etc/open/nope/nope.conf", "/etc/open/there.conf"
	facts := collectOK(t, tr, kvReq(secret, "equals"), fileReq(secret), kvReq(link, "equals"),
		kvReq(missing, "equals"), fileReq(missing), kvReq(there, "equals"))
	wantUnknown(t, facts, model.UnknownKV(secret), "permission denied")
	wantUnknown(t, facts, model.UnknownFile(secret), "permission denied")
	wantUnknown(t, facts, model.UnknownKV(link), "permission denied")
	if m, ok := facts.KV[missing]; !ok || len(m) != 0 || facts.File[missing].Exists {
		t.Errorf("a file that is not there: kv %v, file %+v", facts.KV[missing], facts.File[missing])
	}
	if got := facts.KV[there]["a"]; len(got) != 1 || got[0] != "1" {
		t.Errorf("a readable file: %v", facts.KV[there])
	}
}

// nginx and sshd expand include patterns with glob(3), where "!" negates a
// bracket.
func TestGlobBrackets(t *testing.T) {
	tr := openTree(t, writeTree(t, map[string]string{
		"etc/nginx/conf.d/dns.conf": "", "etc/nginx/conf.d/_unused.conf": "", "etc/nginx/conf.d/!x.conf": "",
	}))
	c := &collector{t: tr}
	for pattern, want := range map[string]string{
		"/etc/nginx/conf.d/[!_]*.conf":  "!x.conf dns.conf",
		"/etc/nginx/conf.d/[^_]*.conf":  "!x.conf dns.conf",
		"/etc/nginx/conf.d/[_!]*.conf":  "!x.conf _unused.conf",
		"/etc/nginx/conf.d/[a-e]*.conf": "dns.conf",
		`/etc/nginx/conf.d/\[!_]*.conf`: "",
	} {
		got, err := c.glob(t.Context(), pattern)
		if err != nil {
			t.Errorf("glob(%s): %v", pattern, err)
			continue
		}
		for i := range got {
			got[i] = filepath.Base(got[i])
		}
		if strings.Join(got, " ") != want {
			t.Errorf("glob(%s) = %v, want %s", pattern, got, want)
		}
	}
	for _, pattern := range []string{"/etc/nginx/conf.d/[[:alpha:]]*.conf", "/etc/nginx/conf.d/[![:digit:]]*", "/etc/nginx/conf.d/[[.a.]]*"} {
		if got, err := c.glob(t.Context(), pattern); err == nil {
			t.Errorf("glob(%s) = %v, want an error", pattern, got)
		}
	}

	root := writeTree(t, map[string]string{
		"etc/os-release":                "ID=debian\n",
		"etc/nginx/nginx.conf":          "http { include conf.d/[!_]*.conf; }\n",
		"etc/nginx/conf.d/dns.conf":     "resolver 127.0.0.53;\n",
		"etc/nginx/conf.d/_unused.conf": "mp4;\n",
	})
	facts := collectOK(t, openTree(t, root), model.FactRequest{Fact: model.FactNginx})
	if facts.Nginx == nil || !hasDirective(facts.Nginx.Directives, "resolver") || hasDirective(facts.Nginx.Directives, "mp4") {
		t.Errorf("nginx = %+v, unknown %v", facts.Nginx, facts.Unknown)
	}
}

func hasDirective(list []model.NginxDirective, name string) bool {
	for _, d := range list {
		if d.Name == name {
			return true
		}
	}
	return false
}

// A quote in a Lua comment, or a brace in a Lua string, must not move the end
// of the block: the directives after it would silently disappear.
func TestNginxLuaBlocks(t *testing.T) {
	const after = "\nresolver 127.0.0.53;\nlocation /b { content_by_lua_block { -- won't block\n } }\n"
	for name, lua := range map[string]string{
		"apostrophe in a comment":           "-- don't cache this\n ngx.say(1)",
		"brace in a comment":                "-- }}} {\n x = {}",
		"long comment":                      "--[[ don't } ]] x = 1",
		"long comment with a level":         "--[==[ ]] don't } ]=] ]==] x = 1",
		"long string":                       "x = [[ isn't } ]]",
		"long string with a level":          "x = [=[ ]] } ]=]",
		"table index is not a long bracket": "x = t[1] y = t[ [1] ] z = {['a}']=1}",
		"escaped quote":                     `x = 'it\'s }' y = "\"}"`,
		"escaped line break":                "x = 'a\\\n}'",
		"escaped z":                         "x = 'a\\z \n  }'",
		"nested tables":                     "x = {{},{a={}}}",
		"minus is not a comment":            "x = 3 - 2 - -1",
	} {
		t.Run(name, func(t *testing.T) {
			got, err := parseNginxString(t, "location /a { content_by_lua_block { "+lua+" } }"+after, nil)
			if err != nil {
				t.Fatal(err)
			}
			if !hasDirective(got, "resolver") || len(got) != 5 {
				t.Errorf("directives %+v", got)
			}
		})
	}
	for name, lua := range map[string]string{
		"string over the end of a line": "x = 'open\n y = 'a'",
		"long string not closed":        "x = [[ a",
		"long comment not closed":       "--[=[ a ]]",
		"string ends the file":          `x = 'a\`,
	} {
		if got, err := parseNginxString(t, "content_by_lua_block { "+lua+" }"+after, nil); !errors.Is(err, errNginxSyntax) {
			t.Errorf("%s: %v, %v, want errNginxSyntax", name, got, err)
		}
	}
}

// The configuration that counts is the one of the process that serves.
func TestNginxRunningConfiguration(t *testing.T) {
	const build = "nginx version: nginx/1.20.0\nconfigure arguments: --prefix=/etc/nginx --conf-path=/etc/nginx/nginx.conf\n"
	const source = "nginx version: nginx/1.20.0\nconfigure arguments: --prefix=/opt/ngx\n"
	files := map[string]string{
		"etc/os-release":              "ID=debian\nVERSION_ID=12\n",
		"etc/nginx/nginx.conf":        "events {}\n",
		"srv/app.conf":                "http { resolver 127.0.0.11; include extra.conf; }\n",
		"srv/extra.conf":              "mp4;\n",
		"srv/pfx/conf/nginx.conf":     "http { resolver 127.0.0.11; }\n",
		"srv/closed/app.conf":         "http {}\n",
		"etc/nginx/alt.conf":          "http { resolver 127.0.0.11; }\n",
		"opt/ngx/conf/nginx.conf":     "events {}\n",
		"usr/share/doc/nginx/unused/": "",
	}
	for _, c := range []struct {
		name, build, ps string
		resolver        bool
		unknown         string
	}{
		{"no nginx process", build, "init\nsshd: /usr/sbin/sshd -D\n", false, ""},
		{"default file", build, "nginx: master process nginx -g daemon off;\nnginx: worker process\n", false, ""},
		{"-c after -g", build, "nginx: master process nginx -g daemon off; -c /srv/app.conf\nnginx: worker process\n", true, ""},
		{"-c in one word", build, "nginx: master process /usr/sbin/nginx -c/srv/app.conf\n", true, ""},
		{"options combined", build, "nginx: master process /usr/sbin/nginx -qc /srv/app.conf\n", true, ""},
		{"-c relative to the prefix", build, "nginx: master process nginx -c alt.conf\n", true, ""},
		{"-p does not move an absolute default", build, "nginx: master process nginx -p /srv/pfx\n", false, ""},
		{"-p moves a relative default", source, "nginx: master process nginx -p /srv/pfx/\n", true, ""},
		{"without a master process", build, "/usr/sbin/nginx -c /srv/app.conf\n", true, ""},
		{"-c names the default file", build, "nginx: master process nginx -c /etc/nginx/nginx.conf\n", false, ""},
		{"file of a container on this host", build, "nginx: master process nginx -c /not/here.conf\n", false, ""},
		{"two files", build, "nginx: master process nginx\nnginx: master process nginx -c /srv/app.conf\n", false, "different configuration files, /etc/nginx/nginx.conf and /srv/app.conf"},
		{"another program names nginx", build, "vi /srv/app.conf nginx -c /srv/app.conf\n", false, ""},
		{"unreadable file", build, "nginx: master process nginx -c /srv/closed/app.conf\n", false, "permission denied"},
	} {
		t.Run(c.name, func(t *testing.T) {
			tr := liveTree(t, writeTree(t, files), map[string]fakeCmd{
				"nginx -V":       {stderr: c.build},
				"ps -e -o args=": {stdout: c.ps},
			})
			tr.fail["/srv/closed/app.conf"] = fs.ErrPermission
			facts := collectOK(t, tr, model.FactRequest{Fact: model.FactNginx})
			if c.unknown != "" {
				wantUnknown(t, facts, model.UnknownNginx, c.unknown)
				return
			}
			if facts.Nginx == nil {
				t.Fatalf("unknown %v", facts.Unknown)
			}
			if got := hasDirective(facts.Nginx.Directives, "resolver"); got != c.resolver {
				t.Errorf("resolver %v, want %v: %+v", got, c.resolver, facts.Nginx.Directives)
			}
		})
	}
	t.Run("without ps", func(t *testing.T) {
		files := map[string]string{"proc/7/cmdline": "nginx: master process nginx -c /srv/app.conf\x00\x00", "proc/8/cmdline": "", "proc/x": ""}
		for name, content := range map[string]string{"etc/os-release": "ID=debian\n", "etc/nginx/nginx.conf": "events {}\n",
			"srv/app.conf": "http { resolver 127.0.0.11; }\n"} {
			files[name] = content
		}
		tr := liveTree(t, writeTree(t, files), map[string]fakeCmd{"nginx -V": {stderr: build}})
		tr.overlay["/proc/1/status"], tr.overlay["/proc/7/status"], tr.overlay["/proc/7/comm"] = statusOf(0), statusOf(0), "nginx\n"
		facts := collectOK(t, tr, model.FactRequest{Fact: model.FactNginx})
		if facts.Nginx == nil || !hasDirective(facts.Nginx.Directives, "resolver") {
			t.Errorf("nginx %+v, unknown %v", facts.Nginx, facts.Unknown)
		}
		// The same process of an ordinary account, next to a default file.
		tr.overlay["/proc/7/status"] = statusOf(1000)
		facts = collectOK(t, tr, model.FactRequest{Fact: model.FactNginx})
		wantUnknown(t, facts, model.UnknownNginx, "not started by the account that runs the services")
	})
}

// One small file included many times must not use unbounded memory.
func TestNginxConfigurationByteBudget(t *testing.T) {
	files := map[string]string{
		"etc/os-release":       "ID=debian\n",
		"etc/nginx/nginx.conf": strings.Repeat("include big.conf;\n", 20),
		"etc/nginx/big.conf":   strings.Repeat("# filler\n", 110000),
	}
	facts := collectOK(t, openTree(t, writeTree(t, files)), model.FactRequest{Fact: model.FactNginx})
	wantUnknown(t, facts, model.UnknownNginx, "larger than the size cap")
}
