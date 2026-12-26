package collect

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/model"
)

// Everything that the search for programs and libraries leaves out has to be said: a flaw of
// what nobody looked at would be called repaired as soon as the others are updated. One test
// per limit, with one more than it takes.

func wordpress(v string) string { return "<?php\n$wp_version = '" + v + "';\n" }

// says reports whether one of the unknown facts has the path and all of the words.
func says(unknown []string, path string, words ...string) bool {
	return slices.ContainsFunc(unknown, func(u string) bool {
		return strings.HasPrefix(u, path+":") && !slices.ContainsFunc(words, func(w string) bool { return !strings.Contains(u, w) })
	})
}

func TestManyWebSites(t *testing.T) {
	files := host(nil)
	for i := range 60 {
		files[fmt.Sprintf("etc/nginx/sites-enabled/customer%02d", i)] = fmt.Sprintf("server { root /var/www/customer%02d; }\n", i)
		files[fmt.Sprintf("var/www/customer%02d/wp-includes/version.php", i)] = wordpress("6.4.1")
		files[fmt.Sprintf("var/www/customer%02d/wp-admin/x", i)] = ""
		files[fmt.Sprintf("var/www/customer%02d/wp-content/x", i)] = ""
	}
	files["var/www/customer58/vendor/composer/installed.json"] = `"name": "phpunit/phpunit", "version": "4.8.8"`
	tr := newRooted(t, files, ps("/usr/sbin/nginx"))
	parts, unknown := partsOf(t, tr, []model.PartKind{model.PartProgram, model.PartComposer})
	if n := len(parts); n != 61 {
		t.Errorf("%d installations instead of 60, and one library: %v", n, parts)
	}
	sameLines(t, "unknown", unknown)
	if tr.count > 80 {
		t.Errorf("%d commands:\n%s", tr.count, strings.Join(tr.lines, "\n"))
	}
	// The same without commands.
	parts, unknown = partsOf(t, openTree(t, tr.root), []model.PartKind{model.PartProgram, model.PartComposer})
	if n := len(parts); n != 61 || len(unknown) > 0 {
		t.Errorf("offline: %d and %v", n, unknown)
	}
}

func TestLimitsOfTheWebAreSaid(t *testing.T) {
	const missing = "web applications can be missing"
	many := func(n int, format string) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, format+"\n", i)
		}
		return b.String()
	}
	for name, c := range map[string]struct {
		files map[string]string
		dirs  []string
		words []string
		quiet bool
	}{
		"files":          {files: map[string]string{"etc/nginx/nginx.conf": "http { }\n"}, words: []string{"files with settings"}},
		"roots":          {files: map[string]string{"etc/nginx/nginx.conf": many(maxWebRoots+1, "root /srv/x%d;")}, words: []string{"name more than"}},
		"below one":      {files: map[string]string{"etc/nginx/nginx.conf": "root /srv/hosting;\n"}, words: []string{"/srv/hosting has more than"}},
		"variable":       {files: map[string]string{"etc/nginx/nginx.conf": "server { root /var/www/$host/web; }\n"}, words: []string{"put together from others"}},
		"apache":         {files: map[string]string{"etc/httpd/conf/httpd.conf": "VirtualDocumentRoot \"/var/www/%0/html\"\n"}, words: []string{"put together from others"}},
		"blank":          {files: map[string]string{"etc/httpd/conf/httpd.conf": "DocumentRoot \"/var/www/our site\"\n"}, words: []string{"unusual characters"}},
		"wide":           {files: map[string]string{"etc/nginx/nginx.conf": "root /srv;\n"}, words: []string{"serves /srv as a whole"}},
		"usual settings": {files: map[string]string{"etc/nginx/nginx.conf": "user root;\nhttp {\n  root   /usr/share/nginx/html;\n  # root /x/$y;\n}\n", "etc/httpd/conf/httpd.conf": "DocumentRoot \"/var/www/html\"\n#DocumentRoot \"/a b\"\nAlias /icons/ \"/usr/share/httpd/icons/\"\n"}, quiet: true},
	} {
		t.Run(name, func(t *testing.T) {
			if name == "files" {
				for i := range maxWebFiles + 1 {
					c.files[fmt.Sprintf("etc/nginx/conf.d/%d.conf", i)] = "x"
				}
			}
			tree := writeTree(t, host(c.files))
			if name == "below one" {
				for i := range maxWebDirs + 1 {
					if err := os.MkdirAll(filepath.Join(tree, "srv/hosting", fmt.Sprint("x", i)), 0o755); err != nil {
						t.Fatal(err)
					}
				}
			}
			for _, kind := range []model.PartKind{model.PartProgram, model.PartComposer} {
				_, unknown := partsOf(t, openTree(t, tree), []model.PartKind{kind})
				if c.quiet {
					sameLines(t, "unknown", unknown)
				} else if !says(unknown, "parts."+string(kind), append(c.words, missing)...) {
					t.Errorf("%s: %q", kind, unknown)
				}
			}
		})
	}
}

func TestLimitsOfUnitsAreSaid(t *testing.T) {
	files := host(map[string]string{
		"srv/apps/shop/lib/catalina.jar": "x", "srv/apps/shop/RELEASE-NOTES": "  Apache Tomcat Version 9.0.80\n",
		"etc/systemd/system/zz-shop.service": "[Service]\nExecStart=/srv/apps/shop/bin/catalina.sh run\n",
	})
	for i := range 130 {
		files[fmt.Sprintf("etc/systemd/system/a%d.service", i)] = "[Service]\nExecStart=/bin/true\n"
	}
	parts, unknown := programsOf(t, openTree(t, writeTree(t, files)), "tomcat")
	sameLines(t, "parts", parts, "tomcat 9.0.80 /srv/apps/shop")
	sameLines(t, "unknown", unknown)
	for i := range maxUnitFiles {
		files[fmt.Sprintf("etc/systemd/system/b%d.service", i)] = ""
	}
	if _, unknown = programsOf(t, openTree(t, writeTree(t, files)), "tomcat"); !says(unknown, "parts.program", "programs that a unit starts can be missing", "units and scripts") {
		t.Errorf("%q", unknown)
	}
	// One unit that names a great many directories.
	var line strings.Builder
	for i := range maxPlacesIn + 1 {
		fmt.Fprintf(&line, " /q%d/x", i)
	}
	_, unknown = programsOf(t, openTree(t, writeTree(t, host(map[string]string{"etc/systemd/system/x.service": "ExecStart=catalina.sh" + line.String() + "\n"}))), "tomcat")
	if !says(unknown, "parts.program.tomcat", "a unit or a script names more directories") {
		t.Errorf("%q", unknown)
	}
}

// An ordinary account starts processes whose command lines name directories. What the machine
// names itself is found all the same, and what the processes push out is said.
func TestProcessesOfAnAccountHideNothing(t *testing.T) {
	files := host(map[string]string{
		"opt/tomcat/lib/catalina.jar": "x", "opt/tomcat/RELEASE-NOTES": "  Apache Tomcat Version 9.0.80\n",
		"etc/nginx/nginx.conf": "root /var/www/site;\n", "var/www/site/wp-includes/version.php": wordpress("4.7.1"),
		"srv/own/lib/catalina.jar": "x", "srv/own/RELEASE-NOTES": "  Apache Tomcat Version 8.5.1\n",
	})
	var line strings.Builder
	line.WriteString("backup -e sleep 100000 catalina.sh jenkins.war")
	for i := range 200 {
		fmt.Fprintf(&line, " /q%d/b/c/d/e/f", i)
	}
	lines := []string{"/usr/sbin/nginx", "java -Dcatalina.home=/srv/own org.apache.catalina.startup.Bootstrap start"}
	for range 30 {
		lines = append(lines, line.String())
	}
	parts, unknown := programsOf(t, newRooted(t, files, ps(lines...)), "tomcat", "wordpress", "jenkins")
	sameLines(t, "parts", parts, "tomcat 9.0.80 /opt/tomcat", "tomcat 8.5.1 /srv/own open", "wordpress 4.7.1 /var/www/site")
	for _, name := range []string{"tomcat", "jenkins"} {
		if !says(unknown, "parts.program."+name, "a process names more directories than are looked at") {
			t.Errorf("%s: %q", name, unknown)
		}
	}
	if says(unknown, "parts.program.wordpress") {
		t.Errorf("WordPress has no process: %q", unknown)
	}
	// Many processes with one directory each.
	lines = lines[:2]
	for i := range maxPlacesOf + 1 {
		lines = append(lines, fmt.Sprintf("catalina.sh /q%d", i))
	}
	if _, unknown = programsOf(t, newRooted(t, files, ps(lines...)), "tomcat"); !says(unknown, "parts.program.tomcat", "the command lines of processes name more directories") {
		t.Errorf("%q", unknown)
	}
	for i := range maxAsked {
		lines = append(lines, fmt.Sprintf("catalina.sh %d", i))
	}
	if _, unknown = programsOf(t, newRooted(t, files, ps(lines...)), "tomcat"); !says(unknown, "parts.program", "only the first") {
		t.Errorf("%q", unknown)
	}
}

// process writes what /proc has about a process: its program, its working directory, when it
// was started and which files it has open.
func process(t *testing.T, tr *rootedCommands, pid int, start int64, exe, cwd string, open ...string) {
	t.Helper()
	dir := fmt.Sprintf("%s/proc/%d", tr.root, pid)
	if err := os.MkdirAll(dir+"/fd", 0o755); err != nil {
		t.Fatal(err)
	}
	link := func(name, to string) {
		if to != "" {
			if err := os.Symlink(to, dir+"/"+name); err != nil {
				t.Fatal(err)
			}
		}
	}
	link("exe", exe)
	link("cwd", cwd)
	for i, f := range open {
		link(fmt.Sprintf("fd/%d", i), f)
	}
	if open == nil { // the scanner has an account without rights, as unprivilegedFS sees to
		if err := os.Chmod(dir+"/fd", 0); err != nil {
			t.Fatal(err)
		}
	}
	stat := fmt.Sprintf("%d (java) S 1 1 1 0 -1 4194560 1 0 0 0 1 1 0 0 20 0 1 0 %d 1 1", pid, (start-1000)*clockTicks)
	for name, text := range map[string]string{dir + "/stat": stat, tr.root + "/proc/stat": "cpu 1\nbtime 1000\n"} {
		if err := os.WriteFile(name, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// The ways in which Java gets a class path that its command line does not name file by file.
// Every one was seen with Java 17: the archives are open, and the command line has no name.
func TestClassPathOfARunningProcess(t *testing.T) {
	const jar = "/opt/shop/lib/log4j-core-2.14.1.jar"
	old := "org.apache.logging.log4j:log4j-core 2.14.1 " + jar + " open"
	for name, c := range map[string]struct {
		line, exe, cwd string
		open           []string
		want, unknown  string
	}{
		"wildcard":               {line: "java -cp /opt/shop/lib/* shop.Main", want: strings.Replace(old, " open", "", 1), unknown: ""},
		"wildcard, open":         {line: "java -cp /opt/shop/lib/* shop.Main", exe: "/usr/bin/java", open: []string{jar}, want: old},
		"as Jib writes it":       {line: "java -cp /app/resources:/app/classes:/opt/shop/lib/* shop.Main", open: []string{jar}, want: old},
		"relative":               {line: "java -cp a/*:lib/* shop.Main", exe: "/usr/bin/java", cwd: "/opt/shop", open: []string{"/dev/null"}, want: strings.Replace(old, " open", " not open", 1)},
		"in the environment":     {line: "java shop.Main", open: []string{"/dev/null", jar}, want: old},
		"a file with arguments":  {line: "java @/opt/shop/args shop.Main", open: []string{jar}, want: old},
		"two relative archives":  {line: "java -cp x/a.jar:lib/log4j-core-2.14.1.jar shop.Main", exe: "/usr/bin/java", cwd: "/opt/shop", open: []string{"/dev/null"}, want: strings.Replace(old, " open", " not open", 1)},
		"nobody may look":        {line: "java shop.Main", unknown: "this account is not told which files they have open"},
		"none open":              {line: "java shop.Main", exe: "/opt/jdk/bin/java", open: []string{"/opt/jdk/lib/jrt-fs.jar"}, unknown: "have none open"},
		"a whole home directory": {line: "java -cp /home/jane/* shop.Main", exe: "/usr/bin/java", open: []string{"/dev/null"}, unknown: "from ~ as a whole"},
	} {
		t.Run(name, func(t *testing.T) {
			tr := newRooted(t, host(map[string]string{jar[1:]: "x", "opt/shop/lib/other.jar": "x"}), ps(c.line))
			process(t, tr, 100, 2000, c.exe, c.cwd, c.open...)
			parts, unknown := partsOf(t, tr, []model.PartKind{model.PartMaven})
			var want []string
			if c.want != "" {
				want = []string{c.want}
			}
			sameLines(t, "parts", parts, want...)
			if c.unknown == "" {
				sameLines(t, "unknown", unknown)
			} else if !says(unknown, "parts.maven", c.unknown) {
				t.Errorf("%q", unknown)
			}
		})
	}
}

// Somebody has put new files into the place of the old ones and has not started the program
// again. The old one with its flaws still runs, and nothing may be called repaired.
func TestNewFilesAndAnOldProcess(t *testing.T) {
	now := time.Now().Unix()
	for name, c := range map[string]struct {
		start int64
		open  []string
		age   time.Duration // how old the content of the version file says it is
		said  bool
	}{
		"started after the update":        {start: now + 100, open: []string{"/opt/tomcat/lib/catalina.jar"}},
		"unpacked again":                  {start: now - 1000, open: []string{"/opt/tomcat/lib/catalina.jar (deleted)"}, age: 240 * time.Hour, said: true},
		"copied over":                     {start: now - 1000, open: []string{"/opt/tomcat/lib/catalina.jar"}, said: true},
		"only the owner changed":          {start: now - 1000, open: []string{"/opt/tomcat/lib/catalina.jar"}, age: 240 * time.Hour},
		"nobody may look at what is open": {start: now - 1000, age: 240 * time.Hour, said: true},
	} {
		t.Run(name, func(t *testing.T) {
			tr := newRooted(t, host(map[string]string{"opt/tomcat/lib/catalina.jar": "x", "opt/tomcat/RELEASE-NOTES": "  Apache Tomcat Version 9.0.100\n"}),
				ps("java -classpath /opt/tomcat/bin/bootstrap.jar -Dcatalina.home=/opt/tomcat org.apache.catalina.startup.Bootstrap start"))
			process(t, tr, 100, c.start, "/usr/bin/java", "/", c.open...)
			when := time.Now().Add(-c.age)
			if err := os.Chtimes(tr.root+"/opt/tomcat/RELEASE-NOTES", when, when); err != nil {
				t.Fatal(err)
			}
			parts, unknown := programsOf(t, tr, "tomcat")
			sameLines(t, "parts", parts, "tomcat 9.0.100 /opt/tomcat open")
			if got := says(unknown, "parts.program.tomcat", "newer than its process", "Start it again"); got != c.said {
				t.Errorf("%v: %q", got, unknown)
			}
		})
	}
	// The directory was moved away and a new one stands in its place.
	tr := newRooted(t, host(map[string]string{
		"opt/tomcat/lib/catalina.jar": "x", "opt/tomcat/RELEASE-NOTES": "  Apache Tomcat Version 9.0.100\n",
		"srv/old/lib/catalina.jar": "x", "srv/old/RELEASE-NOTES": "  Apache Tomcat Version 9.0.80\n"}),
		ps("java -classpath /opt/tomcat/bin/bootstrap.jar -Dcatalina.home=/opt/tomcat org.apache.catalina.startup.Bootstrap start"))
	process(t, tr, 100, now+100, "/usr/bin/java", "/", "/srv/old/bin/bootstrap.jar")
	parts, _ := programsOf(t, tr, "tomcat")
	sameLines(t, "moved", parts, "tomcat 9.0.100 /opt/tomcat open", "tomcat 9.0.80 /srv/old open")

	// A library that is gone from the disk and that a process still uses.
	tr = newRooted(t, host(map[string]string{"opt/shop/lib/log4j-core-2.17.1.jar": "x"}), ps("java -cp /opt/shop/lib/* shop.Main"))
	process(t, tr, 100, now, "/usr/bin/java", "/", "/opt/shop/lib/log4j-core-2.14.1.jar (deleted)")
	parts, _ = partsOf(t, tr, []model.PartKind{model.PartMaven})
	sameLines(t, "libraries", parts, "org.apache.logging.log4j:log4j-core 2.17.1 /opt/shop/lib/log4j-core-2.17.1.jar not open",
		"org.apache.logging.log4j:log4j-core 2.14.1 /opt/shop/lib/log4j-core-2.14.1.jar (replaced since, and a running process still uses it) open")
}

func TestLimitsOfLibrariesAreSaid(t *testing.T) {
	files := host(map[string]string{"opt/tomcat/webapps/a/WEB-INF/lib/struts2-core-2.5.25.jar": "x"})
	var lines []string
	for i := range maxAppDirs + 1 {
		files[fmt.Sprintf("srv/x%d/a.jar", i)] = ""
		lines = append(lines, fmt.Sprintf("java -jar /srv/x%d/a.jar", i))
	}
	parts, unknown := partsOf(t, newRooted(t, files, ps(lines...)), []model.PartKind{model.PartMaven})
	sameLines(t, "the usual place comes first", parts, "org.apache.struts:struts2-core 2.5.25 /opt/tomcat/webapps/a/WEB-INF/lib/struts2-core-2.5.25.jar not open")
	if !says(unknown, "parts.maven", "only the first 20 were looked at") {
		t.Errorf("%q", unknown)
	}
	files = host(nil)
	for i := range maxJars + 1 {
		files[fmt.Sprintf("srv/x/struts2-core-2.3.%d.jar", i)] = ""
	}
	parts, unknown = partsOf(t, newRooted(t, files, ps("java -jar /srv/x/app.jar")), []model.PartKind{model.PartMaven})
	if len(parts) != maxJars || !says(unknown, "parts.maven", "/srv/x has more than 1000 libraries") {
		t.Errorf("%d libraries, %q", len(parts), unknown)
	}
}
