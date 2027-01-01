package collect

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"math/rand/v2"
	"os"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"provaset/internal/model"
)

// The content of the files is the one of the real programs, cut down to what matters. What
// was seen where stands in programtable.go.
const (
	confluencePom = "#Created by Apache Maven 3.9.5\ngroupId=com.atlassian.confluence\nartifactId=confluence-webapp\nversion=%s\n"
	confluenceRun = "/opt/java/openjdk/bin/java -Djava.util.logging.config.file=%[1]s/conf/logging.properties -Dconfluence.context.path= -Ddb.password=MARKER -classpath %[1]s/bin/bootstrap.jar -Dcatalina.home=%[1]s org.apache.catalina.startup.Bootstrap start"
	webappPom     = "confluence/META-INF/maven/com.atlassian.confluence/confluence-webapp/pom.properties"
	papercutText  = "[version]\nname-with-version=PaperCut NG 22.0.5 (Build 63914)\nname=PaperCut NG\nversion-major=22\nversion-minor=0\nversion-patch=5\nversion-suffix=\nversion-build=63914\n"
	teamcityXML   = `<properties version="1.0"><entry key="Server_Version">17.2.0.0</entry><entry key="Display_Version">2023.11.3</entry></properties>`
	debian12      = "ID=debian\nVERSION_ID=12\n"
	dpkgEntry     = "Package: %s\nStatus: install ok installed\nArchitecture: amd64\nVersion: %s\n\n"
)

func archive(t *testing.T, stored bool, members ...string) string {
	t.Helper()
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for i := 0; i < len(members); i += 2 {
		method := zip.Deflate
		if stored {
			method = zip.Store
		}
		w, err := z.CreateHeader(&zip.FileHeader{Name: members[i], Method: method})
		if err == nil {
			_, err = w.Write([]byte(members[i+1]))
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// rootedCommands is a live target whose files lie below a directory of this machine and
// are reached by commands, as over SSH. canned answers the commands that ask about
// processes and packages, by their first words.
type rootedCommands struct {
	remoteFS
	root   string
	canned map[string]string
	count  int
	bytes  int
	lines  []string
}

func newRooted(t *testing.T, files map[string]string, canned map[string]string) *rootedCommands {
	r := &rootedCommands{root: writeTree(t, files), canned: canned}
	openWay(t, r.root)
	inner := unprivilegedFS(t)
	r.remoteFS = remoteFS{run: func(ctx context.Context, argv []string, d time.Duration, most int64) (*CommandResult, error) {
		if err := validateArgv(argv); err != nil {
			return nil, err
		}
		r.count++
		line := strings.Join(argv, " ")
		r.lines = append(r.lines, line)
		for prefix, answer := range r.canned {
			if strings.HasPrefix(line, prefix) {
				r.bytes += len(answer)
				return &CommandResult{Stdout: []byte(answer)}, nil
			}
		}
		if slices.Contains([]string{"ps", "dpkg-query", "rpm", "apk"}, argv[0]) {
			return nil, ErrCommandNotFound
		}
		below := slices.Clone(argv)
		for i := 1; i < len(below); i++ {
			if strings.HasPrefix(below[i], "/") {
				below[i] = r.root + below[i]
			}
		}
		res, err := inner.run(ctx, below, d, most)
		if res != nil {
			res.Stdout = bytes.ReplaceAll(res.Stdout, []byte(r.root), nil)
			res.Stderr = bytes.ReplaceAll(res.Stderr, []byte(r.root), nil)
			r.bytes += len(res.Stdout) + len(res.Stderr)
		}
		return res, err
	}}
	return r
}

func (r *rootedCommands) Kind() string { return model.TransportSSH }
func (r *rootedCommands) ID() string   { return "host1" }
func (r *rootedCommands) Live() bool   { return true }
func (r *rootedCommands) Close() error { return nil }
func (r *rootedCommands) Run(ctx context.Context, argv []string, d time.Duration) (*CommandResult, error) {
	return r.run(ctx, argv, d, 0)
}

// programsOf looks for every program and returns what was found and what is unknown as
// lines. Nothing of the text of a command line may stand in them.
func programsOf(t *testing.T, tr Transport, names ...string) (parts, unknown []string) {
	t.Helper()
	return partsOf(t, tr, []model.PartKind{model.PartProgram}, names...)
}

func partsOf(t *testing.T, tr Transport, kinds []model.PartKind, names ...string) (parts, unknown []string) {
	t.Helper()
	facts, err := Collect(t.Context(), tr, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := func(name string) bool { return len(names) == 0 || slices.Contains(names, name) }
	if err := Parts(t.Context(), tr, facts, func(k model.PartKind) bool { return slices.Contains(kinds, k) }, func(_ model.PartKind, name string) bool { return want(name) }); err != nil {
		t.Fatal(err)
	}
	checkFactsSchema(t, facts)
	for _, p := range facts.Parts {
		line := p.Name + " " + p.Version + " " + p.Place
		if p.Why != "" {
			line += " why: " + p.Why
		}
		if p.Package != "" {
			line += " package: " + p.Package
		}
		if p.Patches != nil {
			line += fmt.Sprintf(" patches: %q", p.Patches)
		}
		if p.Open != nil {
			line += map[bool]string{true: " open", false: " not open"}[*p.Open]
		}
		parts = append(parts, line)
	}
	for _, u := range facts.Unknown {
		if strings.HasPrefix(u.Path, "parts") {
			unknown = append(unknown, u.Path+": "+u.Reason)
		}
	}
	if all := strings.Join(append(slices.Clone(parts), unknown...), "\n"); strings.Contains(all, "MARKER") {
		t.Errorf("a secret came out: %s", all)
	}
	return parts, unknown
}

func sameLines(t *testing.T, what string, got []string, want ...string) {
	t.Helper()
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("%s:\n  %s\nwant:\n  %s", what, strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
}

func host(more map[string]string) map[string]string {
	files := map[string]string{"etc/os-release": debian12, "var/lib/dpkg/status": fmt.Sprintf(dpkgEntry, "base-files", "12.4"), "proc/self/cgroup": "0::/\n", "opt/": "", "etc/systemd/system/": ""}
	for name, text := range more {
		files[name] = text
	}
	return files
}

func ps(lines ...string) map[string]string {
	text := "    1 /sbin/init\n"
	for i, line := range lines {
		text += fmt.Sprintf("%5d %s\n", 100+i, line)
	}
	return map[string]string{"ps -e -ww": text, "dpkg-query -S": ""}
}

func TestProgramsSideBySide(t *testing.T) {
	files := host(map[string]string{
		"opt/atlassian/confluence/" + webappPom:                   fmt.Sprintf(confluencePom, "8.5.3"),
		"srv/wiki/" + webappPom:                                   fmt.Sprintf(confluencePom, "7.19.16"),
		"srv/wiki/lib/catalina.jar":                               "x", // the Tomcat of Confluence is not reported alone
		"srv/wiki/RELEASE-NOTES":                                  "  Apache Tomcat Version 9.0.80\n",
		"opt/tomcat/lib/catalina.jar":                             "x",
		"opt/tomcat/RELEASE-NOTES":                                "=====\n\n                     Apache Tomcat Version 9.0.80\n                            Release Notes\n",
		"opt/TeamCity/bin/teamcity-server.sh":                     "#!/bin/sh\n",
		"opt/TeamCity/BUILD_147512":                               "",
		"opt/TeamCity/webapps/ROOT/WEB-INF/lib/build-version.jar": archive(t, false, "META-INF/", "", "serverVersion.properties.xml", teamcityXML),
		"data/tc-old/bin/teamcity-server.sh":                      "#!/bin/sh\n",
		"data/tc-old/BUILD_72059":                                 "",
		"etc/systemd/system/ci.service":                           "[Service]\nEnvironment=PASSWORD=MARKER\nExecStart=/data/tc-old/bin/teamcity-server.sh run\n",
		"home/papercut/server/version.txt":                        papercutText,
		"opt/java/openjdk/release":                                "IMPLEMENTOR=\"Eclipse Adoptium\"\nJAVA_VERSION=\"17.0.18\"\n",
		"opt/jdk7/release":                                        "JAVA_VERSION=\"1.7.0\"\nOS_NAME=\"Linux\"\n",
		"opt/jdk7/jre/lib/jce.jar":                                archive(t, false, "META-INF/", "", "META-INF/MANIFEST.MF", "Manifest-Version: 1.0\r\nImplementation-Version: 1.7.0_352\r\n\r\n"),
		"opt/jdk6/jre/lib/jce.jar":                                archive(t, false, "META-INF/", "", "META-INF/MANIFEST.MF", "Manifest-Version: 1.0\r\nImplementation-Version: 1.6.0-119\r\n\r\n"),
		"opt/jdk-ga/release":                                      "JAVA_VERSION=\"1.7.0\"\n",
		"usr/java/jdk1.7.0_21/release":                            "JAVA_VERSION=\"1.7.0_21\"\nOS_NAME=\"Linux\"\n",
	})
	tr := newRooted(t, files, ps(fmt.Sprintf(confluenceRun, "/srv/wiki")))
	parts, unknown := programsOf(t, tr)
	sameLines(t, "parts", parts, "confluence-data-center 8.5.3 /opt/atlassian/confluence not open", "confluence-data-center 7.19.16 /srv/wiki open", "tomcat 9.0.80 /opt/tomcat not open",
		"teamcity 2023.11.3 /opt/TeamCity not open", "teamcity 2019.2.4 /data/tc-old not open", "papercut 22.0.5 /home/papercut not open", "java 17.0.18 /opt/java/openjdk open", "java 7.0.21 /usr/java/jdk1.7.0_21 not open",
		"java 7.0.352 /opt/jdk7 not open", "java 6.0.119 /opt/jdk6 not open", "java  /opt/jdk-ga why: release holds no version in the form that the engine knows not open")
	sameLines(t, "unknown", unknown)
	if tr.count > 40 {
		t.Errorf("%d commands:\n%s", tr.count, strings.Join(tr.lines, "\n"))
	}
	// The same machine as a file system without processes: the one in /srv has nothing that names it.
	parts, unknown = programsOf(t, openTree(t, tr.root), "confluence-data-center", "teamcity")
	sameLines(t, "offline", parts, "confluence-data-center 8.5.3 /opt/atlassian/confluence", "teamcity 2023.11.3 /opt/TeamCity", "teamcity 2019.2.4 /data/tc-old")
	sameLines(t, "offline unknown", unknown)
}

func TestProgramsThatCannotBeSeen(t *testing.T) {
	t.Run("closed directory", func(t *testing.T) {
		tr := newRooted(t, host(map[string]string{"opt/atlassian/confluence/" + webappPom: fmt.Sprintf(confluencePom, "8.5.3"), "opt/ManageEngine/ServiceDesk/conf/buildInfo.xml": "x"}), ps())
		for _, dir := range []string{"/opt/atlassian/confluence", "/opt/ManageEngine"} {
			if err := os.Chmod(tr.root+dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if os.Getuid() == 0 {
				if err := os.Chown(tr.root+dir, 0, 0); err != nil {
					t.Fatal(err)
				}
			}
			defer os.Chmod(tr.root+dir, 0o755) //nolint:errcheck // for the clean-up
		}
		parts, unknown := programsOf(t, tr, "confluence-data-center", "manageengine-servicedesk-plus", "papercut")
		if os.Getuid() != 0 {
			t.Skip("the owner of a directory can always enter it here")
		}
		sameLines(t, "parts", parts)
		sameLines(t, "unknown", unknown, "parts.program.confluence-data-center: /opt/atlassian/confluence: permission denied",
			"parts.program.manageengine-servicedesk-plus: /opt/ManageEngine/ServiceDesk: permission denied; /opt/ManageEngine/ServiceDeskPlus: permission denied")
	})
	t.Run("container", func(t *testing.T) {
		id := strings.Repeat("ab12", 16)
		tr := newRooted(t, host(map[string]string{"proc/100/cgroup": "0::/system.slice/docker-" + id + ".scope\n"}), ps(fmt.Sprintf(confluenceRun, "/opt/atlassian/confluence")))
		parts, unknown := programsOf(t, tr, "confluence-data-center", "papercut")
		sameLines(t, "parts", parts)
		sameLines(t, "unknown", unknown, "parts.program.confluence-data-center: a process of Atlassian Confluence runs in a container of this machine, and its files are inside of it: scan it as a target of its own")
	})
	t.Run("a process without its file", func(t *testing.T) {
		tr := newRooted(t, host(nil), ps(fmt.Sprintf(confluenceRun, "/srv/wiki")))
		parts, unknown := programsOf(t, tr, "confluence-data-center")
		sameLines(t, "parts", parts)
		sameLines(t, "unknown", unknown, "parts.program.confluence-data-center: a process of Atlassian Confluence runs, and the file that says its version is in none of the directories that its command line names")
	})
	t.Run("no process list", func(t *testing.T) {
		tr := newRooted(t, host(nil), nil)
		if err := os.RemoveAll(tr.root + "/proc"); err != nil {
			t.Fatal(err)
		}
		_, unknown := programsOf(t, tr, "confluence-data-center")
		if len(unknown) != 1 || !strings.HasPrefix(unknown[0], "parts.program: the processes cannot be listed") {
			t.Errorf("%q", unknown)
		}
	})
	t.Run("only own processes", func(t *testing.T) {
		_, unknown := programsOf(t, newRooted(t, host(nil), map[string]string{"ps -e -ww": "  77 sshd: scan\n"}), "confluence-data-center")
		sameLines(t, "unknown", unknown, "parts.program: this account cannot see the processes of others, so programs in directories of their own can be missing")
	})
}

// An image without ls and stat refuses every directory, and that is one reason.
func TestATargetWithoutCommands(t *testing.T) {
	p := newPrograms(t.Context(), newRooted(t, host(nil), nil), &model.Facts{}, model.PartProgram)
	for _, dir := range []string{"/opt", "/usr/local", "/srv/x"} {
		p.refused("tomcat", dir, fmt.Errorf("stat: %w", ErrCommandNotFound))
		p.refused("webmin", dir, fmt.Errorf("stat: %w", ErrCommandNotFound))
	}
	p.refused("webmin", "/opt", os.ErrPermission)
	want := []model.UnknownFact{{Path: "parts.program", Reason: "the target has no command that lists a directory, so the directories of programs were not looked at"}, {Path: "parts.program.webmin", Reason: "/opt: permission denied"}}
	if got := joinReasons(p.unknown); !slices.Equal(got, want) {
		t.Errorf("%+v", got)
	}
}

func TestProgramFilesThatLie(t *testing.T) {
	pom := fmt.Sprintf(confluencePom, "8.5.3")
	files := host(map[string]string{
		"etc/shadow":            "version=9.9.9\n",
		"opt/confluence-linked": "-> /opt/atlassian/confluence-real",
		"opt/atlassian/confluence-real/" + webappPom: pom,
		"opt/confluence-out/" + webappPom:            "-> /etc/shadow",
		"opt/confluence-odd/" + webappPom:            "version=8.5.3\x1b[31m\n",
		"opt/confluence-dir/" + webappPom + "/x":     "",
		"opt/TeamCity/bin/teamcity-server.sh":        "#!/bin/sh\n",
		"opt/TeamCity/BUILD_1":                       "", "opt/TeamCity/BUILD_147512": "",
		"opt/teamcity2/bin/teamcity-server.sh":                     "#!/bin/sh\n",
		"opt/teamcity2/webapps/ROOT/WEB-INF/lib/build-version.jar": "PK\x03\x04 broken",
		"opt/ManageEngine/PAM360/conf/product.conf":                "product.name=ManageEngine PAM360\nproduct.version=8.8.0\nproduct.build_number=8800\n",
		"opt/ManageEngine/PMP/conf/product.conf":                   "product.name=ManageEngine PasswordManager Pro\nproduct.version=14.0.0\nproduct.build_number=14000\n",
		"opt/ManageEngine/ADSelfServicePlus/conf/product.conf":     "product.name=ManageEngine Something Else\nproduct.build_number=6113\n",
	})
	tr := newRooted(t, files, ps())
	if err := os.MkdirAll(tr.root+"/opt/papercut/server", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(tr.root+"/opt/papercut/server/version.txt", 0o644); err != nil {
		t.Skip(err)
	}
	begin := time.Now()
	parts, unknown := programsOf(t, tr, "confluence-data-center", "teamcity", "papercut", "manageengine-pam360", "manageengine-password-manager-pro", "manageengine-adselfservice-plus")
	if time.Since(begin) > 10*time.Second {
		t.Error("a pipe was read")
	}
	sameLines(t, "parts", parts,
		"confluence-data-center 8.5.3 /opt/atlassian/confluence-real not open",
		"confluence-data-center  /opt/confluence-out why: pom.properties is a link that leads out of the directory of the program, and was not read not open",
		"confluence-data-center  /opt/confluence-odd why: pom.properties holds no version in the form that the engine knows not open",
		"confluence-data-center  /opt/confluence-dir why: no file in its directory says a version not open",
		"teamcity  /opt/TeamCity why: 2 files name a version not open",
		"teamcity  /opt/teamcity2 why: build-version.jar: it is no archive that can be read not open",
		"papercut  /opt/papercut why: version.txt: not a regular file not open",
		"manageengine-pam360 8800 /opt/ManageEngine/PAM360 not open",
		"manageengine-password-manager-pro 14000 /opt/ManageEngine/PMP not open",
	)
	sameLines(t, "unknown", unknown)
}

func TestMakerPackages(t *testing.T) {
	status := ""
	for _, p := range [][2]string{
		{"gitlab-ee", "16.7.2-ee.0"}, {"jenkins", "2.440.1"}, {"plexmediaserver", "1.43.6.11212-fa660d0cd"}, {"elasticsearch", "7.17.0"}, {"kibana", "8.15.0"}, {"webmin", "1.920"},
		{"zimbra-patch", "9.0.0.1724300725.p41-2.u20"}, {"zimbra-core", "9.0.0.GA.3924.UBUNTU20.64-1"},
	} {
		status += fmt.Sprintf(dpkgEntry, p[0], p[1])
	}
	parts, unknown := programsOf(t, newRooted(t, host(map[string]string{"var/lib/dpkg/status": status}), ps()))
	sameLines(t, "parts", parts, "gitlab 16.7.2 the package gitlab-ee", "jenkins 2.440.1 the package jenkins", "plex-media-server 1.43.6.11212 the package plexmediaserver", "elasticsearch 7.17.0 the package elasticsearch",
		"kibana 8.15.0 the package kibana", "webmin 1.920 the package webmin", "zimbra 9.0.0-P41 the package zimbra-patch")
	sameLines(t, "unknown", unknown)

	// Packages with the same name that a distribution built, and forms of rpm.
	for _, c := range []struct{ name, version, want string }{
		{"jenkins", "2.440.3.1716387933-3.el8", ""}, {"jenkins", "2.440.1-1.1", "jenkins 2.440.1"}, {"jenkins", "2.541", "jenkins 2.541"},
		{"elasticsearch", "1.6.2+dfsg-1~deb8u1", ""}, {"elasticsearch", "8.15.0-1", "elasticsearch 8.15.0"}, {"gitlab-ce", "17.0.1-ce.0.el9", "gitlab 17.0.1"}, {"gitlab", "16.0.8+ds1-2", ""},
		{"zimbra-patch", "10.1.1.1724988106-2.r8", "zimbra 10.1.1"}, {"zimbra-core", "8.8.15.GA.3869.RHEL8.64-1", "zimbra 8.8.15"}, {"webmin", "2.105-1", "webmin 2.105"},
		// Every one of these was read in the package list of its maker, or in the image couchdb:3.2.1.
		{"google-chrome-stable", "159.0.8154.112-1", "google-chrome 159.0.8154.112"}, {"mongodb-org-server", "7.0.50", "mongodb 7.0.50"}, {"wazuh-manager", "4.14.12-1", "wazuh 4.14.12"},
		{"couchdb", "3.5.4.2~bookworm", "couchdb 3.5.4.2"}, {"couchdb", "3.2.1-1~bullseye", "couchdb 3.2.1"}, {"couchdb", "1.4.0-3+deb8u1", ""}, {"onlyoffice-documentserver", "9.4.0-129", "onlyoffice-document-server 9.4.0"},
		{"onlyoffice-communityserver", "12.9.1.1989", "onlyoffice-workspace 12.9.1"}, {"omi", "1.9.4.0", "omi 1.9.4.0"}, {"omi", "1.6.8-1", "omi 1.6.8.1"}, {"jfrog-artifactory-oss", "7.161.26", "artifactory 7.161.26"},
		{"zammad", "7.0.2-1781669454.9dc15acf.bookworm", "zammad 7.0.2"}, {"zabbix-frontend-php", "1:5.4.12-1+ubuntu20.04", "zabbix 5.4.12"}, {"zabbix-frontend-php", "1:6.0.14+dfsg-1", ""}, {"zabbix-web", "6.0.40-1.el9", ""},
		// A form that nobody has seen, of a package that only its maker has.
		{"wazuh-manager", "5.0-beta", "wazuh "}, {"splunk", "x", "splunk "},
	} {
		p := &programs{c: &collector{facts: &model.Facts{Pkg: map[string]model.PkgFact{c.name: {Version: c.version, Manager: model.ManagerRPM}}}}}
		for i := range programTable {
			p.entries = append(p.entries, &programTable[i])
		}
		p.fromPackages()
		got := ""
		for _, part := range p.out {
			got += part.Name + " " + part.Version
		}
		if got != c.want {
			t.Errorf("%s %s: %q, want %q", c.name, c.version, got, c.want)
		}
	}
}

func TestWebApplications(t *testing.T) {
	d10 := "class Drupal {\n\n  /**\n   * The current system version.\n   */\n  const VERSION = '10.2.5';\n"
	d7 := "<?php\n/**\n * The current system version.\n */\ndefine('VERSION', '7.98');\n"
	files := host(map[string]string{
		"etc/apache2/apache2.conf":                     "ServerRoot \"/etc/apache2\"\n",
		"etc/apache2/sites-enabled/000-default.conf":   "<VirtualHost *:80>\n\tDocumentRoot /var/www/html\n\tAlias /old \"/usr/share/drupal7\"\n</VirtualHost>\n",
		"etc/nginx/nginx.conf":                         "http { }\n",
		"etc/nginx/conf.d/shop.conf":                   "server {\n  root /home/jane/shop/web;\n  set $x MARKER;\n}\n",
		"var/www/html/":                                "",
		"var/www/html/intranet/includes/bootstrap.inc": d7,
		"home/jane/shop/web/core/lib/Drupal.php":       d10,
		"var/www/html/core/includes/bootstrap.inc":     "<?php\n// that of Drupal 10\n",
		"usr/share/drupal7/includes/bootstrap.inc":     strings.Replace(d7, "7.98", "7.32", 1),
	})
	canned := ps("/usr/sbin/apache2 -k start")
	canned["dpkg-query -S"] = "drupal7: /usr/share/drupal7/includes/bootstrap.inc\n"
	parts, unknown := programsOf(t, newRooted(t, files, canned), "drupal")
	sameLines(t, "parts", parts, "drupal 7.98 /var/www/html/intranet", "drupal 10.2.5 ~/shop/web", "drupal 7.32 /usr/share/drupal7 package: drupal7")
	sameLines(t, "unknown", unknown)

	delete(canned, "dpkg-query -S") // nobody can say whose file it is
	parts, _ = programsOf(t, newRooted(t, files, canned), "drupal")
	sameLines(t, "without an answer", parts, "drupal 7.98 /var/www/html/intranet", "drupal 10.2.5 ~/shop/web",
		"drupal  /usr/share/drupal7 why: whether it belongs to a package of the distribution is not known: the command is not installed on the target")

	// A file system that lies on the scanner has the lists of dpkg.
	files["var/lib/dpkg/info/drupal7.list"] = "/.\n/usr/share/drupal7\n/usr/share/drupal7/includes/bootstrap.inc\n"
	parts, _ = programsOf(t, openTree(t, writeTree(t, files)), "drupal")
	sameLines(t, "offline", parts, "drupal 7.98 /var/www/html/intranet", "drupal 10.2.5 ~/shop/web", "drupal 7.32 /usr/share/drupal7 package: drupal7")
}

// The file of WordPress as it is in 4.9.8 and 7.1.4. The one that a package has brought belongs to it.
func TestWordPress(t *testing.T) {
	version := func(v string) string {
		return "<?php\n/**\n * WordPress Version\n *\n * Contains version information for the current WordPress release.\n */\n\n/**\n * The WordPress version string.\n *\n * @global string $wp_version\n */\n$wp_version = '" + v + "';\n\n$wp_db_version = 60717;\n"
	}
	files := host(map[string]string{
		"etc/nginx/nginx.conf":                      "http { server { listen 80; root /var/www/html; } server { listen 81; root /srv/blog; } }\n",
		"var/www/html/wp-includes/version.php":      version("4.9.8"),
		"var/www/html/news/wp-includes/version.php": version("7.1"),
		"srv/blog/wp-includes/version.php":          version("7.2-alpha-61000"),
	})
	parts, unknown := programsOf(t, newRooted(t, files, nil), "wordpress")
	sameLines(t, "parts", parts, "wordpress 4.9.8 /var/www/html", "wordpress 7.1 /var/www/html/news", "wordpress  /srv/blog why: version.php holds no version in the form that the engine knows")
	sameLines(t, "unknown", unknown)
}

func TestSimpleHelpPatch(t *testing.T) {
	run := func(log string) []string {
		parts, _ := programsOf(t, newRooted(t, host(map[string]string{"opt/SimpleHelp/serverstart.sh": "", "opt/SimpleHelp/startup.log": log}), ps()), "simplehelp")
		return parts
	}
	first := "[SimpleHelp] Server Version v5.3.9\n[SimpleHelp] Patch 070125\n"
	sameLines(t, "patched", run("[SimpleHelp] Server Version v5.4.10\n[SimpleHelp] x\n[SimpleHelp] Patch 070125\n"), `simplehelp 5.4.10 /opt/SimpleHelp patches: ["Patch 070125"] not open`)
	sameLines(t, "the last start counts", run(first+"[SimpleHelp] Server Version v5.4.10\n"), `simplehelp 5.4.10 /opt/SimpleHelp patches: [] not open`)
	sameLines(t, "an empty log", run(""), "simplehelp  /opt/SimpleHelp why: startup.log holds no version in the form that the engine knows not open")
	sameLines(t, "a long log", run(first+strings.Repeat("x\n", 600_000)), "simplehelp  /opt/SimpleHelp why: startup.log is longer than what is read of a log not open")
}

func TestManifestOfABigArchive(t *testing.T) {
	manifest := "Manifest-Version: 1.0\r\nJenkins-Version: 2.440.1\r\n\r\n"
	noise := make([]byte, 300_000)
	rand.NewChaCha8([32]byte{}).Read(noise)
	for _, stored := range []bool{false, true} {
		war := archive(t, stored, "META-INF/", "", "META-INF/LICENSE", "text", "META-INF/MANIFEST.MF", manifest, "winstone.jar", string(noise))
		got, err := firstMember([]byte(war[:maxVersionBytes]), "META-INF/MANIFEST.MF")
		if stored && err == nil || !stored && (err != nil || string(got) != manifest) {
			// The writer of Go leaves the size of a stored member to the end, and then
			// nobody can tell where it stops.
			t.Errorf("stored %v: %q, %v", stored, got, err)
		}
	}
	late := archive(t, false, "a", string(noise), "META-INF/MANIFEST.MF", manifest)
	if _, err := firstMember([]byte(late[:maxVersionBytes]), "META-INF/MANIFEST.MF"); err == nil {
		t.Error("a manifest behind the beginning was found")
	}
}

func FuzzFirstMember(f *testing.F) {
	f.Add([]byte("PK\x03\x04"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if out, err := firstMember(data, "a"); err == nil && len(out) > maxVersionBytes {
			t.Error("too much")
		}
	})
}

// Every entry can be found and read: it has a way in and a pattern with a group.
func TestProgramTable(t *testing.T) {
	seen := map[string]bool{}
	for _, e := range programTable {
		if seen[e.name] || e.title == "" {
			t.Errorf("%s stands twice or has no title", e.name)
		}
		seen[e.name] = true
		if len(e.usual) == 0 && !e.web && len(e.packages) == 0 && e.inside == nil {
			t.Errorf("%s: nothing leads to it", e.name)
		}
		if (len(e.usual) > 0 || e.web || e.runs != nil) && len(e.files) == 0 {
			t.Errorf("%s has no file with a version", e.name)
		}
		for _, f := range e.files {
			if f.version.NumSubexp() == 0 || !slices.Contains(model.PartFounds(), f.found) || strings.HasPrefix(f.file, "/") || strings.Contains(f.file, "..") {
				t.Errorf("%s: %s", e.name, f.file)
			}
		}
		for _, dir := range e.usual {
			if hasGlobMeta(dir) && hasGlobMeta(strings.TrimSuffix(dir, dir[strings.LastIndex(dir, "/"):])) {
				t.Errorf("%s: only the last part of %s may have a wildcard", e.name, dir)
			}
		}
	}
	for in, want := range map[string]string{"1.8.0_202": "8.0.202", "1.7.0_05": "7.0.5", "1.7.0": "", "11.0.15": "11.0.15", "21": "21", "1.8.0_10": "8.0.10"} {
		if got := javaForm(in); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
}
