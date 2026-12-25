package collect

import (
	"fmt"
	"strings"
	"testing"

	"provaset/internal/model"
)

func phpReq(keys ...string) model.FactRequest {
	return model.FactRequest{Fact: model.FactPHP, Keys: model.Keys(keys...)}
}

// phpText renders one line per interface: name, version, pool and values.
func phpText(facts *model.Facts, keys ...string) string {
	if facts.PHP == nil {
		return "unknown"
	}
	var out []string
	for _, s := range facts.PHP.SAPIs {
		line := s.Name + " " + s.Version + " " + s.Pool + ":"
		for _, key := range keys {
			line += " " + settingText(s.Settings[key])
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n")
}

func TestPHPOracle(t *testing.T) {
	var cases []struct {
		Files map[string]string
		PHP   map[string]*string
	}
	readOracle(t, "php.json", &cases)
	defaults := map[string]string{"memory_limit": "128M", "session.upload_progress.enabled": "1", "expose_php": "1",
		"disable_functions": "", "user_agent": "", "date.timezone": "UTC"}
	unknown, compared := 0, 0
	for i, c := range cases {
		files := baseSystem(c.Files)
		files["/usr/bin/php8.2"] = "binary"
		files["/etc/php/8.2/cli/"] = ""
		for key, def := range defaults {
			facts := collectOK(t, openTree(t, writeTree(t, files)), phpReq(key))
			if facts.PHP == nil {
				unknown++
				continue
			}
			got := def
			if list := facts.PHP.SAPIs[0].Settings[key]; len(list) == 1 {
				got = list[0].Value
			}
			want := *c.PHP[key]
			if compared++; got != want && !(got == "0" && want == "") {
				t.Errorf("case %d, %s: got %q, PHP says %q\n%q", i, key, got, want, c.Files)
			}
		}
	}
	// Files with a line PHP cannot read are unknown for every key.
	if compared < 240 || unknown > 65 {
		t.Errorf("%d compared, %d unknown", compared, unknown)
	}
}

func debianPHP(more map[string]string) map[string]string {
	files := baseSystem(map[string]string{
		"/usr/bin/php8.2": "", "/usr/sbin/php-fpm8.2": "", "/usr/lib/apache2/modules/libphp8.2.so": "",
		"/etc/php/8.2/cli/php.ini":         "memory_limit = -1\n",
		"/etc/php/8.2/apache2/php.ini":     "memory_limit = 128M\nsession.upload_progress.enabled = On\n",
		"/etc/php/8.2/fpm/php.ini":         "memory_limit = 128M\n",
		"/etc/php/8.2/fpm/conf.d/10-a.ini": "session.upload_progress.enabled = Off\n",
		"/etc/php/8.2/fpm/php-fpm.conf":    "[global]\npid = /run/php/php8.2-fpm.pid\ninclude=/etc/php/8.2/fpm/pool.d/*.conf\n",
		"/etc/php/8.2/fpm/pool.d/www.conf": "[www]\nuser = www-data\nlisten = /run/php/php8.2-fpm.sock\n;php_admin_value[memory_limit] = 32M\nenv[PASSWORD] = " + marker + "\n",
		"/etc/php/8.2/fpm/pool.d/big.conf": "[big]\nphp_admin_value[memory_limit] = 512M\nphp_value[memory_limit] = 1M\nphp_flag[session.upload_progress.enabled] = yes\n",
		"/etc/apache2/apache2.conf":        "ServerRoot /etc/apache2\n",
		"/etc/apache2/envvars":             "",
		"/etc/php/7.4/cli/php.ini":         "memory_limit = 7M\n", // left behind, the program is gone
	})
	for p, content := range more {
		files[p] = content
	}
	return files
}

func TestPHPLayouts(t *testing.T) {
	keys := []string{"memory_limit", "session.upload_progress.enabled"}
	facts := collectOK(t, openTree(t, writeTree(t, debianPHP(nil))), phpReq(keys...))
	noMarker(t, facts)
	if got, want := phpText(facts, keys...), "apache2handler 8.2 : 128M 1\ncli 8.2 : -1 \nfpm-fcgi 8.2 big: 512M 1\nfpm-fcgi 8.2 www: 128M 0"; got != want {
		t.Errorf("Debian:\n%s\nwant\n%s\n%v", got, want, facts.Unknown)
	}

	rocky := map[string]string{
		"/etc/os-release": "ID=rocky\nVERSION_ID=\"9.4\"\n", "/usr/bin/php": "", "/usr/sbin/php-fpm": "",
		"/etc/php.ini": "memory_limit = 128M\n", "/etc/php.d/20-x.ini": "session.upload_progress.enabled=0\n",
		"/etc/php-fpm.conf": "include=/etc/php-fpm.d/*.conf\n[global]\n", "/etc/php-fpm.d/www.conf": "[www]\nphp_value[session.save_handler] = files\n",
	}
	facts = collectOK(t, openTree(t, writeTree(t, rocky)), phpReq(keys...))
	if got, want := phpText(facts, keys...), "cli  : 128M 0\nfpm-fcgi  www: 128M 0"; got != want {
		t.Errorf("Rocky:\n%s\n%v", got, facts.Unknown)
	}

	// The official image has no php.ini, and PHP uses its defaults.
	image := baseSystem(map[string]string{"/usr/local/bin/php": "", "/usr/local/etc/php/conf.d/docker-php-ext-sodium.ini": "extension=sodium\n",
		"/usr/local/etc/php/php.ini-production": "memory_limit = 1M\n"})
	facts = collectOK(t, openTree(t, writeTree(t, image)), phpReq("memory_limit", "extension"))
	if got := phpText(facts, "memory_limit", "extension"); got != "cli  :  sodium" {
		t.Errorf("image: %q %v", got, facts.Unknown)
	}
	alpine := map[string]string{"/etc/os-release": "ID=alpine\nVERSION_ID=3.19.1\n", "/usr/sbin/php-fpm83": "", "/etc/php83/php.ini": "memory_limit=5M\n",
		"/etc/php83/php-fpm.conf": "include=/etc/php83/php-fpm.d/*.conf\n", "/etc/php83/php-fpm.d/www.conf": "[www]\n"}
	facts = collectOK(t, openTree(t, writeTree(t, alpine)), phpReq("memory_limit"))
	if got := phpText(facts, "memory_limit"); got != "fpm-fcgi 8.3 www: 5M" {
		t.Errorf("Alpine: %q %v", got, facts.Unknown)
	}
	// "No interface" would read as "not exposed" on a host whose PHP is
	// somewhere else.
	facts = collectOK(t, openTree(t, writeTree(t, baseSystem(nil))), phpReq("memory_limit"))
	wantUnknown(t, facts, "php", "no PHP in the places")
	files := debianPHP(map[string]string{"/var/lib/dpkg/status": dpkgEntries("uwsgi-plugin-php=2.0.21-5.1")})
	wantUnknown(t, collectOK(t, openTree(t, writeTree(t, files)), phpReq("memory_limit")), "php", "uwsgi-plugin-php")
}

func TestPHPUnknown(t *testing.T) {
	fpmUnit := "/lib/systemd/system/php8.2-fpm.service"
	cases := []struct {
		name   string
		more   map[string]string
		reason string
	}{
		{"a constant", map[string]string{"/etc/php/8.2/cli/php.ini": "memory_limit = PHP_INT_MAX\n"}, "worked out when PHP starts"},
		{"a line PHP cannot read", map[string]string{"/etc/php/8.2/cli/php.ini": "(x\nmemory_limit = 1\n"}, "/etc/php/8.2/cli/php.ini"},
		{"for one path", map[string]string{"/etc/php/8.2/cli/php.ini": "[PATH=/srv]\nmemory_limit = 1\n"}, "one path or host"},
		{"Apache sets it", map[string]string{"/etc/apache2/apache2.conf": "<Directory /srv>\nphp_admin_value memory_limit 1G\n</Directory>\n"}, "configuration of Apache sets memory_limit"},
		{"Apache cannot be read", map[string]string{"/etc/apache2/apache2.conf": "Include none\n"}, "not there"},
		{"another directory", map[string]string{"/etc/apache2/apache2.conf": "PHPIniDir /srv\n"}, "another directory"},
		{"no pool", map[string]string{"/etc/php/8.2/fpm/php-fpm.conf": "[global]\n"}, "no pool"},
		{"a drop-in sets it", map[string]string{fpmUnit: "[Service]\nExecStart=/usr/sbin/php-fpm8.2 --nodaemonize -d memory_limit=1G\n"}, "command line"},
		{"another php.ini", map[string]string{fpmUnit: "[Service]\nExecStart=/usr/sbin/php-fpm8.2 -c /srv/php.ini\n"}, "php.ini of its own"},
		{"another scan directory", map[string]string{fpmUnit: "[Service]\nEnvironment=PHP_INI_SCAN_DIR=/srv\nExecStart=/usr/sbin/php-fpm8.2\n"}, "another place"},
	}
	for _, c := range cases {
		facts := collectOK(t, openTree(t, writeTree(t, debianPHP(c.more))), phpReq("memory_limit"))
		wantUnknown(t, facts, "php", c.reason)
	}
	tr := liveTree(t, writeTree(t, debianPHP(nil)), nil)
	tr.fail["/etc/php/8.2/fpm/pool.d/big.conf"] = permissionDenied
	wantUnknown(t, collectOK(t, tr, phpReq("memory_limit")), "php", "permission denied")
	// A setting that names a secret, and one with a password in a URL.
	facts := collectOK(t, openTree(t, writeTree(t, debianPHP(map[string]string{
		"/etc/php/8.2/cli/php.ini": "mysqli.default_pw = " + marker + "\nsession.save_path = \"tcp://u:" + marker + "@h:6379\"\n"}))),
		phpReq("mysqli.default_pw", "session.save_path"))
	noMarker(t, facts)
	if got := strings.Split(phpText(facts, "mysqli.default_pw", "session.save_path"), "\n")[1]; got != "cli 8.2 : <secret> tcp://h:6379" {
		t.Errorf("secrets: %s", fmt.Sprint(got))
	}
}
