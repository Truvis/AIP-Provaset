package collect

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"provaset/internal/model"
)

// debianRequests is every kind of request, against the Debian fixture.
var debianRequests = []model.FactRequest{
	unitReq("cups-browsed.service"),
	unitReq("ssh.service"),
	unitReq("sshd.service"),
	unitReq("nginx.service"),
	unitReq("telnet.service"),
	unitReq("systemd-journald.service"),
	unitReq("getty@tty1.service"),
	unitReq("legacyd.service"),
	unitReq("nope.service"),
	listenersReq,
	sshdReq,
	nginxReq,
	kvReq("/etc/cups/cups-browsed.conf", model.KVSpace),
	kvReq("/etc/sysctl.conf", model.KVEquals),
	kvReq("/etc/default/example", model.KVEquals),
	kvReq("/etc/redis/redis.conf", model.KVSpace),
	kvReq("/etc/login.defs", model.KVSpace),
	kvReq("/etc/nope.conf", model.KVSpace),
	fileReq("/etc/ssh/sshd_config"),
	fileReq("/etc/os-release"),
	fileReq("/etc/nologin"),
	fileReq("/etc/nginx"),
	sysctlReq("kernel.unprivileged_userns_clone"),
	sysctlReq("kernel.no_such_key"),
	procReq("cups-browsed"),
	procReq("systemd-resolved"),
	procReq("apache2"),
	productReq(model.ProductNginx),
	productReq(model.ProductOpenSSH),
	productReq(model.ProductHTTPD),
}

func wantDebianOSAndPkg(t *testing.T, facts *model.Facts) {
	t.Helper()
	wantOS := &model.OSFact{ID: "debian", VersionID: "12", Family: "debian", PrettyName: "Debian GNU/Linux 12 (bookworm)"}
	if !reflect.DeepEqual(facts.OS, wantOS) {
		t.Errorf("os = %+v, want %+v", facts.OS, wantOS)
	}
	wantPkg := map[string]model.PkgFact{
		"libc6":          {Version: "2.36-9+deb12u9", Source: "glibc", Manager: "dpkg", Arch: "amd64"},
		"libgcc-s1":      {Version: "12.2.0-14", Source: "gcc-12", Manager: "dpkg", Arch: "amd64"},
		"cpp":            {Version: "4:12.2.0-3", Source: "gcc-defaults", SourceVersion: "1.203", Manager: "dpkg", Arch: "amd64"},
		"cups-browsed":   {Version: "1.28.17-3", Source: "cups-filters", Manager: "dpkg", Arch: "amd64"},
		"cups-filters":   {Version: "1.28.17-3", Source: "cups-filters", Manager: "dpkg", Arch: "amd64"},
		"openssh-server": {Version: "1:9.2p1-2+deb12u2", Source: "openssh", Manager: "dpkg", Arch: "amd64"},
		"nginx":          {Version: "1.22.1-9", Source: "nginx", Manager: "dpkg", Arch: "amd64"},
		"nginx-common":   {Version: "1.22.1-9", Source: "nginx", Manager: "dpkg", Arch: "all"},
		// Unpacked and not configured: its files are on disk.
		"half-done": {Version: "0.9-1", Source: "half-done", Manager: "dpkg", Arch: "amd64"},
		// Two architectures installed: the lower version is kept.
		"libexample1": {Version: "2.0-1", Source: "example", Manager: "dpkg", Arch: "i386"},
	}
	if !reflect.DeepEqual(facts.Pkg, wantPkg) {
		for name, want := range wantPkg {
			if got, ok := facts.Pkg[name]; !ok || got != want {
				t.Errorf("pkg[%s] = %+v (present %v), want %+v", name, got, ok, want)
			}
		}
		for name := range facts.Pkg {
			if _, ok := wantPkg[name]; !ok {
				t.Errorf("pkg[%s] should not be listed (removed or never installed)", name)
			}
		}
	}
}

// wantDebianDirectives is the nginx fixture as a flat list, includes
// followed in place.
var wantDebianDirectives = []model.NginxDirective{
	{Name: "user", Args: []string{"www-data"}, Context: "main"},
	{Name: "worker_processes", Args: []string{"auto"}, Context: "main"},
	{Name: "pid", Args: []string{"/run/nginx.pid"}, Context: "main"},
	{Name: "error_log", Args: []string{"/var/log/nginx/error.log"}, Context: "main"},
	{Name: "include", Args: []string{"/etc/nginx/modules-enabled/*.conf"}, Context: "main"},
	{Name: "load_module", Args: []string{"modules/ngx_http_geoip_module.so"}, Context: "main"},
	{Name: "events", Args: []string{}, Context: "main"},
	{Name: "worker_connections", Args: []string{"768"}, Context: "events"},
	{Name: "http", Args: []string{}, Context: "main"},
	{Name: "sendfile", Args: []string{"on"}, Context: "http"},
	{Name: "tcp_nopush", Args: []string{"on"}, Context: "http"},
	{Name: "types_hash_max_size", Args: []string{"2048"}, Context: "http"},
	{Name: "server_tokens", Args: []string{"off"}, Context: "http"},
	{Name: "include", Args: []string{"/etc/nginx/mime.types"}, Context: "http"},
	{Name: "types", Args: []string{}, Context: "http"},
	{Name: "default_type", Args: []string{"application/octet-stream"}, Context: "http"},
	{Name: "map", Args: []string{"$http_upgrade", "$connection_upgrade"}, Context: "http"},
	{Name: "log_format", Args: []string{"main", `$remote_addr - $remote_user [$time_local] "$request" `, "$status $body_bytes_sent"}, Context: "http"},
	{Name: "ssl_protocols", Args: []string{"TLSv1.2", "TLSv1.3"}, Context: "http"},
	{Name: "gzip", Args: []string{"on"}, Context: "http"},
	{Name: "include", Args: []string{"/etc/nginx/conf.d/*.conf"}, Context: "http"},
	{Name: "upstream", Args: []string{"backend"}, Context: "http"},
	{Name: "server", Args: []string{"127.0.0.1:8080"}, Context: "http/upstream"},
	{Name: "keepalive", Args: []string{"16"}, Context: "http/upstream"},
	{Name: "include", Args: []string{"/etc/nginx/sites-enabled/*"}, Context: "http"},
	{Name: "server", Args: []string{}, Context: "http"},
	{Name: "listen", Args: []string{"80", "default_server"}, Context: "http/server"},
	{Name: "listen", Args: []string{"[::]:80", "default_server"}, Context: "http/server"},
	{Name: "server_name", Args: []string{"_"}, Context: "http/server"},
	{Name: "root", Args: []string{"/var/www/html"}, Context: "http/server"},
	{Name: "resolver", Args: []string{"127.0.0.11", "valid=30s"}, Context: "http/server"},
	{Name: "location", Args: []string{"/"}, Context: "http/server"},
	{Name: "try_files", Args: []string{"$uri", "$uri/", "=404"}, Context: "http/server/location"},
	{Name: "location", Args: []string{"~", `\.php$`}, Context: "http/server"},
	{Name: "include", Args: []string{"snippets/fastcgi-php.conf"}, Context: "http/server/location"},
	{Name: "fastcgi_split_path_info", Args: []string{`^(.+?\.php)(/.*)$`}, Context: "http/server/location"},
	{Name: "fastcgi_index", Args: []string{"index.php"}, Context: "http/server/location"},
	{Name: "fastcgi_param", Args: []string{"SCRIPT_FILENAME", "$document_root$fastcgi_script_name"}, Context: "http/server/location"},
	{Name: "fastcgi_pass", Args: []string{"unix:/run/php/php-fpm.sock"}, Context: "http/server/location"},
	{Name: "location", Args: []string{"/api/"}, Context: "http/server"},
	{Name: "proxy_pass", Args: []string{"http://backend"}, Context: "http/server/location"},
	{Name: "proxy_set_header", Args: []string{"Host", "$host"}, Context: "http/server/location"},
	{Name: "proxy_set_header", Args: []string{"Authorization", Redacted}, Context: "http/server/location"},
	{Name: "if", Args: []string{"($request_method", "=", "POST)"}, Context: "http/server/location"},
	{Name: "return", Args: []string{"405"}, Context: "http/server/location/if"},
}

// wantDirectives compares name, arguments and context. The block numbers have
// a test of their own, TestNginxBlockNumbers.
func wantDirectives(t *testing.T, numbered, want []model.NginxDirective) {
	t.Helper()
	got := append([]model.NginxDirective(nil), numbered...)
	for i := range got {
		if n := len(got[i].Blocks); n > 0 && got[i].Block != got[i].Blocks[n-1] || n == 0 && (got[i].Block != 0 || got[i].Context != "main") {
			t.Errorf("directive %d: block %d, blocks %v, context %s", i, got[i].Block, got[i].Blocks, got[i].Context)
		}
		got[i].Block, got[i].Blocks, got[i].At = 0, nil, "" // TestNginxPlaces is about At
	}
	for i := 0; i < len(got) || i < len(want); i++ {
		switch {
		case i >= len(got):
			t.Errorf("directive %d missing: %+v", i, want[i])
		case i >= len(want):
			t.Errorf("directive %d unexpected: %+v", i, got[i])
		case !reflect.DeepEqual(got[i], want[i]):
			t.Errorf("directive %d:\n got %+v\nwant %+v", i, got[i], want[i])
		}
	}
}

func wantDebianKV(t *testing.T, facts *model.Facts) {
	t.Helper()
	want := map[string]map[string][]string{
		"/etc/cups/cups-browsed.conf": {
			"browseremoteprotocols":  {"dnssd", "cups"},
			"browselocalprotocols":   {"dnssd"},
			"browseallow":            {"192.0.2.0/24", "198.51.100.7"},
			"createippprinterqueues": {"All"},
		},
		"/etc/sysctl.conf": {
			"net.ipv4.ip_forward":              {"1"},
			"net.ipv4.conf.all.rp_filter":      {"1"},
			"kernel.unprivileged_userns_clone": {"0"},
			"net.ipv4.tcp_rmem":                {"4096", "87380", "6291456"},
		},
		"/etc/default/example": {
			"example_opts": {"--listen", "0.0.0.0", "--verbose"},
			"enabled":      {"Yes"},
			"modules":      {"alpha", "beta", "gamma"},
			"empty":        {},
			"bare_flag":    {},
			"upstream_url": {"https://backend.example.com/api"},
			// The file has one section, so every key is there twice.
			"main.example_opts": {"--listen", "0.0.0.0", "--verbose"},
			"main.enabled":      {"Yes"},
			"main.modules":      {"alpha", "beta", "gamma"},
			"main.empty":        {},
			"main.bare_flag":    {},
			"main.upstream_url": {"https://backend.example.com/api"},
		},
		"/etc/redis/redis.conf": {
			"bind":           {"127.0.0.1", "::1"},
			"protected-mode": {"yes"},
			"requirepass":    {Redacted},
		},
		"/etc/login.defs": {
			"pass_max_days":  {"99999"},
			"pass_min_days":  {"0"},
			"umask":          {"022"},
			"encrypt_method": {"SHA512"},
		},
		// A file that does not exist is a known, empty map.
		"/etc/nope.conf": {},
	}
	if !reflect.DeepEqual(facts.KV, want) {
		got, _ := json.MarshalIndent(facts.KV, "", " ")
		exp, _ := json.MarshalIndent(want, "", " ")
		t.Errorf("kv:\n got %s\nwant %s", got, exp)
	}
}

func wantDebianFiles(t *testing.T, facts *model.Facts) {
	t.Helper()
	st, err := os.Stat(filepath.Join(fixtureRoot("debian12"), "etc/ssh/sshd_config"))
	if err != nil {
		t.Fatal(err)
	}
	got := facts.File["/etc/ssh/sshd_config"]
	if !got.Exists || got.Size != st.Size() || got.Mode != octalMode(st.Mode()) || !regexp.MustCompile(`^0[0-7]{3}$`).MatchString(got.Mode) {
		t.Errorf("file[/etc/ssh/sshd_config] = %+v, on disk size %d mode %v", got, st.Size(), st.Mode())
	}
	if f, ok := facts.File["/etc/nologin"]; !ok || f.Exists || f.Mode != "" || f.Size != 0 {
		t.Errorf("file[/etc/nologin] = %+v (present %v), want a known absent file", f, ok)
	}
	// /etc/os-release is a link into /usr/lib, which a link may lead to.
	if f := facts.File["/etc/os-release"]; !f.Exists || f.Size == 0 {
		t.Errorf("file[/etc/os-release] = %+v", f)
	}
	if f := facts.File["/etc/nginx"]; !f.Exists {
		t.Errorf("file[/etc/nginx] = %+v", f)
	}
	for _, p := range []string{"/etc/ssh/sshd_config", "/etc/os-release", "/etc/nologin", "/etc/nginx"} {
		wantKnown(t, facts, "file."+p)
	}
}

func TestCollectDebianOffline(t *testing.T) {
	at := fixedNow(t)
	tr := openFixture(t, "debian12")
	facts := collectOK(t, tr, debianRequests...)

	if facts.Target == nil || facts.Target.Transport != model.TransportRootfs || facts.Target.ID != tr.ID() || !facts.Target.CollectedAt.Equal(at) {
		t.Errorf("target = %+v", facts.Target)
	}
	wantDebianOSAndPkg(t, facts)

	// Units: enabled from the unit-file links, active never known offline.
	wantEnabled := map[string]string{
		"cups-browsed.service":     "true",    // wanted by multi-user.target
		"ssh.service":              "true",    // wanted by multi-user.target
		"sshd.service":             "true",    // alias link to ssh.service
		"nginx.service":            "false",   // has [Install], no link
		"telnet.service":           "false",   // masked
		"systemd-journald.service": "unknown", // static
		"getty@tty1.service":       "false",   // template with [Install], instance not linked
		"legacyd.service":          "unknown", // init script only
		"nope.service":             "false",   // does not exist
	}
	for name, want := range wantEnabled {
		u, ok := facts.Unit[name]
		if !ok {
			t.Errorf("unit[%s] missing", name)
			continue
		}
		if got := boolText(u.Enabled); got != want {
			t.Errorf("unit[%s].enabled = %s, want %s", name, got, want)
		}
		if (want == "unknown") != facts.IsUnknown(model.UnknownUnitEnabled(name)) {
			t.Errorf("unit[%s].enabled: unknown list does not agree with the value", name)
		}
		if u.Active != nil {
			t.Errorf("unit[%s].active = %v on an offline target", name, *u.Active)
		}
		wantUnknown(t, facts, model.UnknownUnitActive(name), "offline rootfs")
	}
	wantUnknown(t, facts, "unit.systemd-journald.service.enabled", "static unit")
	wantUnknown(t, facts, "unit.legacyd.service.enabled", "init script")

	// Runtime facts are unknown, each with its canonical path.
	for _, p := range []string{
		"listeners", "sysctl.kernel.unprivileged_userns_clone", "sysctl.kernel.no_such_key",
		"proc.cups-browsed", "proc.systemd-resolved", "proc.apache2",
	} {
		wantUnknown(t, facts, p, "offline rootfs: no runtime state")
	}
	if facts.Listeners != nil || facts.Sysctl != nil || facts.Proc != nil {
		t.Errorf("runtime groups must stay absent offline: listeners %v sysctl %v proc %v",
			facts.Listeners, facts.Sysctl, facts.Proc)
	}
	// The fixture tree holds no binaries, so the products are known to be
	// absent. TestOfflineProduct has the other cases.
	for _, p := range []string{"product.nginx", "product.openssh", "product.httpd"} {
		wantKnown(t, facts, p)
	}
	if facts.Product == nil || len(facts.Product) != 0 {
		t.Errorf("product = %v, want an empty map: looked for and not there", facts.Product)
	}

	// sshd: parsed from sshd_config.
	wantSSHD := map[string]string{
		"permitrootlogin":              "without-password", // from the included file, which is read first
		"logingracetime":               "60",               // 1m, first value wins over 300 in 90-late.conf
		"clientaliveinterval":          "300",
		"port":                         "22 2222",
		"listenaddress":                "0.0.0.0",
		"passwordauthentication":       "no",
		"kbdinteractiveauthentication": "no",
		"usepam":                       "yes",
		"x11forwarding":                "yes",
		"printmotd":                    "no",
		"acceptenv":                    "LANG LC_*",
		"subsystem":                    "sftp /usr/lib/openssh/sftp-server",
		"banner":                       "/etc/issue net",
		"maxauthtries":                 "4",
		"permitemptypasswords":         "no", // default: the Match block's value is not global
		"maxsessions":                  "10", // default
		"pubkeyauthentication":         "yes",
		MatchBlocksKey:                 "2",
	}
	for k, want := range wantSSHD {
		if got, ok := facts.SSHD[k]; !ok || got != want {
			t.Errorf("sshd[%s] = %q (present %v), want %q", k, got, ok, want)
		}
	}
	for _, k := range []string{"ciphers", "macs", "kexalgorithms", "include", "match"} {
		if v, ok := facts.SSHD[k]; ok {
			t.Errorf("sshd[%s] = %q: must be absent when the file does not set it", k, v)
		}
	}
	wantKnown(t, facts, "sshd")

	// nginx: directives from files, version from the package, modules
	// unknown.
	if facts.Nginx == nil {
		t.Fatalf("nginx missing: %v", facts.Unknown)
	}
	wantDirectives(t, facts.Nginx.Directives, wantDebianDirectives)
	if facts.Nginx.Version != "1.22.1" {
		t.Errorf("nginx.version = %q, want the upstream version of the nginx package", facts.Nginx.Version)
	}
	wantKnown(t, facts, "nginx.version")
	if facts.Nginx.Modules != nil {
		t.Errorf("nginx.modules = %v on an offline target", facts.Nginx.Modules)
	}
	wantUnknown(t, facts, "nginx.modules", "offline rootfs")

	wantDebianKV(t, facts)
	wantDebianFiles(t, facts)

	// No raw file content, comments or credentials in the document.
	doc := string(checkFactsSchema(t, facts))
	for _, leak := range []string{
		"placeholder-value-for-tests", "Which protocols will we use", "This is the sshd server",
		"hide the version", "text/html", "not-a-directive", "ExecStart", "Defaults for the example service",
	} {
		if strings.Contains(doc, leak) {
			t.Errorf("facts contain raw file content %q", leak)
		}
	}
}

// debianLive is the Debian fixture as a running host, with recorded command
// output.
func debianLive(t *testing.T) *fakeTransport {
	t.Helper()
	f := liveFixture(t, "debian12", map[string]fakeCmd{
		"systemctl is-enabled -- cups-browsed.service":     {stdout: "enabled\n"},
		"systemctl is-active -- cups-browsed.service":      {stdout: "active\n"},
		"systemctl is-enabled -- ssh.service":              {stdout: "enabled\n"},
		"systemctl is-active -- ssh.service":               {stdout: "active\n"},
		"systemctl is-enabled -- sshd.service":             {stdout: "alias\n"},
		"systemctl is-active -- sshd.service":              {stdout: "active\n"},
		"systemctl is-enabled -- nginx.service":            {stdout: "disabled\n", exit: 1},
		"systemctl is-active -- nginx.service":             {stdout: "inactive\n", exit: 3},
		"systemctl is-enabled -- telnet.service":           {stdout: "masked\n", exit: 1},
		"systemctl is-active -- telnet.service":            {stdout: "inactive\n", exit: 3},
		"systemctl is-enabled -- systemd-journald.service": {stdout: "static\n"},
		"systemctl is-active -- systemd-journald.service":  {stdout: "active\n"},
		"systemctl is-enabled -- getty@tty1.service":       {stdout: "enabled\n"},
		"systemctl is-active -- getty@tty1.service":        {stdout: "activating\n", exit: 3},
		"systemctl is-enabled -- legacyd.service":          {stdout: "generated\n"},
		"systemctl is-active -- legacyd.service":           {stdout: "failed\n", exit: 3},
		"systemctl is-enabled -- nope.service":             {stdout: "not-found\n", exit: 4},
		"systemctl is-active -- nope.service":              {stdout: "inactive\n", exit: 4},
		"ss -H -lntup":                                     {stdout: recorded(t, "debian12/ss.txt")},
		"sshd -T":                                          {stdout: recorded(t, "debian12/sshd-T.txt")},
		"nginx -V":                                         {stderr: recorded(t, "debian12/nginx-V.txt")},
		"nginx -v":                                         {stderr: "nginx version: nginx/1.22.1\n"},
		"sshd -V":                                          {stderr: "OpenSSH_9.2p1 Debian-2+deb12u2, OpenSSL 3.0.11 19 Sep 2023\n"},
		"ps -e -o pid=,comm=":                              {stdout: recorded(t, "debian12/ps.txt")},
	})
	f.overlay["/run/systemd/system/.present"] = ""
	f.overlay["/proc/sys/kernel/unprivileged_userns_clone"] = "1\n"
	return f
}

func TestCollectDebianLive(t *testing.T) {
	fixedNow(t)
	tr := debianLive(t)
	facts := collectOK(t, tr, debianRequests...)

	if facts.Target.Transport != model.TransportSSH || facts.Target.ID != "host1" {
		t.Errorf("target = %+v", facts.Target)
	}
	wantDebianOSAndPkg(t, facts)

	wantUnits := map[string][2]string{
		"cups-browsed.service":     {"true", "true"},
		"ssh.service":              {"true", "true"},
		"sshd.service":             {"true", "true"},
		"nginx.service":            {"false", "false"},
		"telnet.service":           {"false", "false"},
		"systemd-journald.service": {"unknown", "true"},
		"getty@tty1.service":       {"true", "true"}, // activating counts as active
		"legacyd.service":          {"unknown", "false"},
		"nope.service":             {"false", "false"},
	}
	for name, want := range wantUnits {
		u := facts.Unit[name]
		if boolText(u.Enabled) != want[0] || boolText(u.Active) != want[1] {
			t.Errorf("unit[%s] = enabled %s active %s, want %s %s", name, boolText(u.Enabled), boolText(u.Active), want[0], want[1])
		}
	}
	wantUnknown(t, facts, "unit.systemd-journald.service.enabled", "static")
	wantUnknown(t, facts, "unit.legacyd.service.enabled", "generated")

	wantListeners := []model.Listener{
		{Proto: "tcp", Address: "0.0.0.0", Port: 22, Process: "sshd"},
		{Proto: "tcp", Address: "::", Port: 22, Process: "sshd"},
		{Proto: "tcp", Address: "0.0.0.0", Port: 80, Process: "nginx"},
		{Proto: "tcp", Address: "127.0.0.1", Port: 631},
		{Proto: "tcp", Address: "fe80::1", Port: 8443},
		{Proto: "tcp", Address: "::", Port: 9090}, // "*" in ss output
		{Proto: "udp", Address: "127.0.0.53", Port: 53, Process: "systemd-resolve"},
		{Proto: "udp", Address: "0.0.0.0", Port: 631, Process: "cups-browsed"},
		{Proto: "udp", Address: "::", Port: 5353, Process: "avahi-daemon"},
	}
	if !reflect.DeepEqual(facts.Listeners, wantListeners) {
		t.Errorf("listeners:\n got %+v\nwant %+v", facts.Listeners, wantListeners)
	}

	// sshd: the effective configuration as sshd printed it.
	wantSSHD := map[string]string{
		"logingracetime":         "60",
		"permitrootlogin":        "without-password",
		"passwordauthentication": "no",
		"listenaddress":          "[::]:22 0.0.0.0:22",
		"hostkey":                "/etc/ssh/ssh_host_rsa_key /etc/ssh/ssh_host_ed25519_key",
		"ciphers":                "chacha20-poly1305@openssh.com,aes128-ctr,aes192-ctr,aes256-ctr,aes128-gcm@openssh.com,aes256-gcm@openssh.com",
		"loglevel":               "INFO",
		"banner":                 "/etc/issue net",
	}
	for k, want := range wantSSHD {
		if got := facts.SSHD[k]; got != want {
			t.Errorf("sshd[%s] = %q, want %q", k, got, want)
		}
	}
	if _, ok := facts.SSHD[MatchBlocksKey]; ok {
		t.Error("the file parser's marker appears in sshd -T output")
	}

	// nginx: version and modules from the binary, directives from files.
	wantDirectives(t, facts.Nginx.Directives, wantDebianDirectives)
	wantModules := []string{"http_ssl_module", "http_stub_status_module", "http_realip_module", "http_v2_module", "stream", "http_geoip_module", "http-echo"}
	if facts.Nginx.Version != "1.22.1" || !reflect.DeepEqual(facts.Nginx.Modules, wantModules) {
		t.Errorf("nginx version %q modules %v", facts.Nginx.Version, facts.Nginx.Modules)
	}
	if tr.ran("nginx -T") {
		t.Error("nginx -T was executed")
	}

	wantDebianKV(t, facts)
	wantDebianFiles(t, facts)

	// sysctl: a key the kernel has, and one it does not have.
	if got := facts.Sysctl["kernel.unprivileged_userns_clone"]; got != "1" {
		t.Errorf("sysctl = %q", got)
	}
	if _, ok := facts.Sysctl["kernel.no_such_key"]; ok {
		t.Error("a key the kernel does not have has a value")
	}
	wantKnown(t, facts, "sysctl.kernel.no_such_key")

	wantProc := map[string]model.ProcFact{
		"cups-browsed":     {Running: true},
		"systemd-resolved": {Running: true}, // the kernel cuts names to 15 bytes
		"apache2":          {Running: false},
	}
	if !reflect.DeepEqual(facts.Proc, wantProc) {
		t.Errorf("proc = %+v, want %+v", facts.Proc, wantProc)
	}

	wantProduct := map[string]model.ProductFact{
		"nginx":   {Version: "1.22.1"},
		"openssh": {Version: "9.2p1"},
		// httpd: no command on the target, so no entry and not unknown.
	}
	if !reflect.DeepEqual(facts.Product, wantProduct) {
		t.Errorf("product = %+v, want %+v", facts.Product, wantProduct)
	}
	wantKnown(t, facts, "product.httpd")

	if len(facts.Unknown) != 2 {
		t.Errorf("unknown = %+v, want only the two unit enablement entries", facts.Unknown)
	}

	// Every command that ran is in the collector's closed list, and no
	// request parameter was glued into another argument.
	for _, call := range tr.calls {
		name, _, _ := strings.Cut(call, " ")
		if !commands[name] {
			t.Errorf("command outside the list was run: %q", call)
		}
	}
	doc := string(checkFactsSchema(t, facts))
	if strings.Contains(doc, "placeholder-value-for-tests") {
		t.Error("facts contain a credential from a configuration file")
	}
}

// Collecting the same target twice gives the same document.
func TestCollectIsDeterministic(t *testing.T) {
	fixedNow(t)
	a := checkFactsSchema(t, collectOK(t, debianLive(t), debianRequests...))
	reversed := append([]model.FactRequest{}, debianRequests...)
	b := checkFactsSchema(t, collectOK(t, debianLive(t), debianRequests...))
	if string(a) != string(b) {
		t.Error("two collections of the same target differ")
	}
	// Duplicate requests change nothing.
	c := checkFactsSchema(t, collectOK(t, debianLive(t), append(reversed, debianRequests...)...))
	if string(a) != string(c) {
		t.Error("duplicate requests changed the result")
	}
}

func TestCollectAlwaysCollectsOSAndPkg(t *testing.T) {
	facts := collectOK(t, openFixture(t, "debian12"))
	if facts.OS == nil || len(facts.Pkg) == 0 {
		t.Errorf("os %v pkg %d", facts.OS, len(facts.Pkg))
	}
	if got := facts.Groups(); !reflect.DeepEqual(got, []string{"os", "pkg"}) {
		t.Errorf("groups without requests = %v", got)
	}
	if len(facts.Unknown) != 0 {
		t.Errorf("unknown = %v", facts.Unknown)
	}
}

func TestCollectAlpineOffline(t *testing.T) {
	tr := openFixture(t, "alpine319")
	facts := collectOK(t, tr,
		unitReq("nginx.service"), unitReq("sshd.service"), unitReq("cups.socket"),
		nginxReq, sshdReq, listenersReq, productReq(model.ProductNginx))

	wantOS := &model.OSFact{ID: "alpine", VersionID: "3.19.1", Family: "alpine", PrettyName: "Alpine Linux v3.19"}
	if !reflect.DeepEqual(facts.OS, wantOS) {
		t.Errorf("os = %+v", facts.OS)
	}
	wantPkg := map[string]model.PkgFact{
		"musl":    {Version: "1.2.4_git20230717-r4", Source: "musl", Manager: "apk", Arch: "x86_64"},
		"busybox": {Version: "1.36.1-r15", Source: "busybox", Manager: "apk", Arch: "x86_64"},
		// No commit in the database, as in the packages of nginx.org.
		"nginx":                 {Version: "1.24.0-r15", Source: "nginx", Manager: "apk", Arch: "x86_64", Vendor: model.NoVendor},
		"openssh-server":        {Version: "9.6_p1-r0", Source: "openssh", Manager: "apk", Arch: "x86_64"},
		"openssh-server-common": {Version: "9.6_p1-r0", Source: "openssh", Manager: "apk", Arch: "x86_64"},
		"ssl_client":            {Version: "1.36.1-r15", Source: "busybox", Manager: "apk", Arch: "x86_64"},
	}
	if !reflect.DeepEqual(facts.Pkg, wantPkg) {
		t.Errorf("pkg = %+v", facts.Pkg)
	}

	// OpenRC: enabled means linked into a runlevel.
	if got := boolText(facts.Unit["nginx.service"].Enabled); got != "true" {
		t.Errorf("nginx.service enabled = %s", got)
	}
	if got := boolText(facts.Unit["sshd.service"].Enabled); got != "false" {
		t.Errorf("sshd.service enabled = %s", got)
	}
	if got := boolText(facts.Unit["cups.socket"].Enabled); got != "false" {
		t.Errorf("cups.socket enabled = %s (OpenRC has no sockets)", got)
	}
	for _, name := range []string{"nginx.service", "sshd.service", "cups.socket"} {
		wantUnknown(t, facts, model.UnknownUnitActive(name), "offline rootfs")
	}

	if facts.Nginx == nil || facts.Nginx.Version != "1.24.0" {
		t.Fatalf("nginx = %+v", facts.Nginx)
	}
	var names []string
	for _, d := range facts.Nginx.Directives {
		names = append(names, d.Context+":"+d.Name)
	}
	wantNames := "main:user main:worker_processes main:pcre_jit main:error_log main:events events:worker_connections " +
		"main:http http:include http:types http:server_tokens http:client_max_body_size http:include " +
		"http:server http/server:listen http/server:location http/server/location:return"
	if strings.Join(names, " ") != wantNames {
		t.Errorf("nginx directives:\n got %s\nwant %s", strings.Join(names, " "), wantNames)
	}
	wantUnknown(t, facts, "nginx.modules", "offline")

	if facts.SSHD["passwordauthentication"] != "yes" ||
		facts.SSHD["ciphers"] != "aes256-gcm@openssh.com,chacha20-poly1305@openssh.com" ||
		facts.SSHD["authorizedkeysfile"] != ".ssh/authorized_keys" ||
		facts.SSHD["logingracetime"] != "120" || facts.SSHD["permitrootlogin"] != "without-password" {
		t.Errorf("sshd = %v", facts.SSHD)
	}
	if _, ok := facts.SSHD["macs"]; ok {
		t.Error("macs has a value though the file does not set it")
	}
	if _, ok := facts.SSHD[MatchBlocksKey]; ok {
		t.Error("match marker without a Match block")
	}
	wantUnknown(t, facts, "listeners", "offline")
	wantKnown(t, facts, "product.nginx") // no binary in the fixture tree
}

// Alpine as a running container: BusyBox tools, no ss, OpenRC not started.
func TestCollectAlpineLive(t *testing.T) {
	cmds := map[string]fakeCmd{
		"ps -e -o pid=,comm=":     {stderr: "ps: unrecognized option: e\n", exit: 1},
		"ps -o pid=,comm=":        {stdout: "    1 nginx\n   29 nginx\n   41 ps\n"},
		"nginx -V":                {stderr: "nginx version: nginx/1.24.0\nbuilt with OpenSSL 3.1.4 24 Oct 2023\nconfigure arguments: --prefix=/var/lib/nginx --conf-path=/etc/nginx/nginx.conf --with-http_ssl_module\n"},
		"nginx -v":                {stderr: "nginx version: nginx/1.24.0\n"},
		"rc-service nginx status": {stdout: " * status: started\n"},
		"rc-service sshd status":  {stdout: " * status: stopped\n", exit: 3},
	}
	tr := liveFixture(t, "alpine319", cmds)
	tr.kind = model.TransportDocker
	tr.id = "alpine-lab"
	tr.overlay["/proc/net/tcp"] = recorded(t, "misc/proc-net-tcp.txt")
	tr.overlay["/proc/net/tcp6"] = recorded(t, "misc/proc-net-tcp6.txt")
	tr.overlay["/proc/net/udp"] = recorded(t, "misc/proc-net-udp.txt")

	reqs := []model.FactRequest{
		unitReq("nginx.service"), unitReq("sshd.service"), listenersReq,
		procReq("nginx"), procReq("sshd"), productReq(model.ProductNginx), productReq(model.ProductOpenSSH), nginxReq,
	}
	facts := collectOK(t, tr, reqs...)

	// OpenRC is installed and not running (a container): active is unknown.
	if boolText(facts.Unit["nginx.service"].Enabled) != "true" {
		t.Errorf("nginx.service = %+v", facts.Unit["nginx.service"])
	}
	wantUnknown(t, facts, "unit.nginx.service.active", "OpenRC is not running")
	if tr.ran("rc-service") {
		t.Error("rc-service was asked although OpenRC is not running")
	}

	// No ss: the kernel tables are read instead.
	wantListeners := []model.Listener{
		{Proto: "tcp", Address: "0.0.0.0", Port: 22},
		{Proto: "tcp", Address: "::", Port: 22},
		{Proto: "tcp", Address: "::1", Port: 80},
		{Proto: "tcp", Address: "127.0.0.1", Port: 631},
		{Proto: "udp", Address: "0.0.0.0", Port: 631},
	}
	if !reflect.DeepEqual(facts.Listeners, wantListeners) {
		t.Errorf("listeners from /proc/net:\n got %+v\nwant %+v", facts.Listeners, wantListeners)
	}

	// BusyBox ps does not know -e. The second form is used.
	if !facts.Proc["nginx"].Running || facts.Proc["sshd"].Running {
		t.Errorf("proc = %+v", facts.Proc)
	}
	if facts.Product["nginx"].Version != "1.24.0" {
		t.Errorf("product = %+v", facts.Product)
	}
	if _, ok := facts.Product["openssh"]; ok || facts.IsUnknown("product.openssh") {
		t.Errorf("openssh is not installed: no entry and not unknown; product = %+v", facts.Product)
	}
	if facts.Nginx.Version != "1.24.0" || !reflect.DeepEqual(facts.Nginx.Modules, []string{"http_ssl_module"}) {
		t.Errorf("nginx = %+v", facts.Nginx)
	}

	// With OpenRC running, rc-service decides.
	tr2 := liveFixture(t, "alpine319", cmds)
	tr2.overlay[openrcRunning] = "default\n"
	facts = collectOK(t, tr2, unitReq("nginx.service"), unitReq("sshd.service"))
	if boolText(facts.Unit["nginx.service"].Active) != "true" || boolText(facts.Unit["sshd.service"].Active) != "false" {
		t.Errorf("units with OpenRC running: %+v", facts.Unit)
	}
}

func TestCollectRockyOfflineReadsTheRPMDatabase(t *testing.T) {
	tr := openFixture(t, "rocky9")
	facts := collectOK(t, tr, unitReq("sshd.service"), unitReq("httpd.service"), sshdReq,
		kvReq("/etc/httpd/conf/httpd.conf", model.KVSpace), kvReq("/etc/sysctl.d/10-default-yama-scope.conf", model.KVEquals))

	wantOS := &model.OSFact{ID: "rocky", VersionID: "9.4", Family: "rhel", PrettyName: "Rocky Linux 9.4 (Blue Onyx)"}
	if !reflect.DeepEqual(facts.OS, wantOS) {
		t.Errorf("os = %+v", facts.OS)
	}
	if !reflect.DeepEqual(facts.Pkg, wantRockyPkg) {
		got, _ := json.MarshalIndent(facts.Pkg, "", " ")
		t.Errorf("pkg from rpmdb.sqlite = %s", got)
	}
	if boolText(facts.Unit["sshd.service"].Enabled) != "true" || boolText(facts.Unit["httpd.service"].Enabled) != "false" {
		t.Errorf("units = %+v", facts.Unit)
	}
	// Included files are read in lexical order: 01- before 50-.
	if facts.SSHD["permitrootlogin"] != "yes" || facts.SSHD["challengeresponseauthentication"] != "no" ||
		facts.SSHD["syslogfacility"] != "AUTHPRIV" || facts.SSHD["x11forwarding"] != "yes" {
		t.Errorf("sshd = %v", facts.SSHD)
	}
	httpd := facts.KV["/etc/httpd/conf/httpd.conf"]
	if !reflect.DeepEqual(httpd["servertokens"], []string{"OS"}) || !reflect.DeepEqual(httpd["serverroot"], []string{"/etc/httpd"}) {
		t.Errorf("httpd.conf = %v", httpd)
	}
	if got := facts.KV["/etc/sysctl.d/10-default-yama-scope.conf"]["kernel.yama.ptrace_scope"]; !reflect.DeepEqual(got, []string{"0"}) {
		t.Errorf("sysctl.d = %v", got)
	}

	// The database in the image was not modified and has no new neighbours.
	entries, err := os.ReadDir(filepath.Join(fixtureRoot("rocky9"), "var/lib/rpm"))
	if err != nil || len(entries) != 1 || entries[0].Name() != "rpmdb.sqlite" {
		t.Errorf("files next to the rpm database after reading it: %v, %v", entries, err)
	}
}

func TestCollectRockyLiveUsesRPMQuery(t *testing.T) {
	rpmLine := strings.Join(rpmQueryArgv, " ")
	tr := liveFixture(t, "rocky9", map[string]fakeCmd{
		rpmLine:        {stdout: recorded(t, "rocky9/rpm-qa.txt")},
		"httpd -v":     {stdout: "Server version: Apache/2.4.57 (Rocky Linux)\nServer built:   Feb  1 2024 00:00:00\n"},
		"sshd -V":      {stderr: recorded(t, "misc/sshd-V-old.txt"), exit: 1},
		"sshd -T":      {stderr: "sshd: no hostkeys available -- exiting.\n", exit: 1},
		"ss -H -lntup": {stderr: "ss: invalid option -- 'H'\n", exit: 255},
		"ss -lntup":    {stdout: "Netid State   Recv-Q Send-Q Local Address:Port Peer Address:Port Process\ntcp   LISTEN  0      128          0.0.0.0:22        0.0.0.0:*\n"},
	})
	facts := collectOK(t, tr, productReq(model.ProductHTTPD), productReq(model.ProductOpenSSH), productReq(model.ProductNginx), sshdReq, listenersReq)

	// The same package list as the database gives.
	if !reflect.DeepEqual(facts.Pkg, wantRockyPkg) {
		got, _ := json.MarshalIndent(facts.Pkg, "", " ")
		t.Errorf("pkg from rpm -qa = %s", got)
	}
	if want := `rpm -qa --qf %{NAME}\t%{EPOCH}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\t%{MODULARITYLABEL}\t%{VENDOR}\n`; rpmLine != want {
		t.Errorf("rpm argv = %q, want %q", rpmLine, want)
	}
	wantProduct := map[string]model.ProductFact{
		"httpd":   {Version: "2.4.57"},
		"openssh": {Version: "8.9p1"}, // from the usage text of an sshd without -V
	}
	if !reflect.DeepEqual(facts.Product, wantProduct) {
		t.Errorf("product = %+v", facts.Product)
	}
	// sshd -T is not permitted for this account: the files are parsed.
	if facts.SSHD["permitrootlogin"] != "yes" || facts.SSHD["logingracetime"] != "120" {
		t.Errorf("sshd fallback = %v", facts.SSHD)
	}
	// An old ss without -H: the header line is skipped.
	if !reflect.DeepEqual(facts.Listeners, []model.Listener{{Proto: "tcp", Address: "0.0.0.0", Port: 22}}) {
		t.Errorf("listeners = %+v", facts.Listeners)
	}

	// No rpm command on a live target: the database file is read.
	tr2 := liveFixture(t, "rocky9", nil)
	facts = collectOK(t, tr2)
	if !reflect.DeepEqual(facts.Pkg, wantRockyPkg) {
		t.Errorf("pkg without the rpm command = %+v", facts.Pkg)
	}
}

func TestCollectRequestErrors(t *testing.T) {
	tr := openFixture(t, "debian12")
	if _, err := Collect(bg, tr, []model.FactRequest{{Fact: "exec", Name: "id"}}); err == nil {
		t.Error("unknown fact accepted")
	}
	if _, err := Collect(bg, nil, nil); err == nil {
		t.Error("nil transport accepted")
	}
	odd := liveFixture(t, "debian12", nil)
	odd.kind = "telnet"
	if _, err := Collect(bg, odd, nil); err == nil {
		t.Error("unknown transport kind accepted")
	}
	ctx, cancel := context.WithCancel(bg)
	cancel()
	if _, err := Collect(ctx, tr, nil); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: %v", err)
	}
}

// Two kv requests for one path with different formats cannot both be
// served, because the fact is keyed by path.
func TestCollectKVFormatConflict(t *testing.T) {
	tr := openFixture(t, "debian12")
	facts := collectOK(t, tr,
		kvReq("/etc/sysctl.conf", model.KVEquals),
		kvReq("/etc/login.defs", model.KVSpace),
		kvReq("/etc/sysctl.conf", model.KVSpace),
		kvReq("/etc/login.defs", model.KVSpace))
	wantUnknown(t, facts, "kv./etc/sysctl.conf", "both")
	if _, ok := facts.KV["/etc/sysctl.conf"]; ok {
		t.Error("a conflicting kv request still produced a value")
	}
	if len(facts.KV["/etc/login.defs"]) == 0 {
		t.Error("a repeated identical request was treated as a conflict")
	}
}
