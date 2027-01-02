package collect

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"provaset/internal/model"
)

var libraryKinds = []model.PartKind{model.PartMaven, model.PartPyPI, model.PartNPM, model.PartComposer}

// The paths are those of real installations: Solr 8.3.0, GeoServer 2.25.1, Langflow 1.2.0,
// n8n 1.120.0 and mongo-express 0.49.0 in the images of their makers.
func TestLibraries(t *testing.T) {
	installed := `{
    "packages": [
        {
            "name": "craftcms/cms",
            "version": "4.4.14",
            "version_normalized": "4.4.14.0"
        },
        {
            "name": "facade/ignition",
            "version": "v2.5.1"
        },
        {
            "name": "yiisoft/yii2",
            "version": "dev-master"
        }
    ]
}`
	files := host(map[string]string{
		"opt/solr-8.3.0/server/solr-webapp/webapp/WEB-INF/lib/solr-core-8.3.0.jar":  "x",
		"opt/solr-8.3.0/server/start.jar":                                           archive(t, false, "META-INF/MANIFEST.MF", "x"),
		"usr/local/tomcat/webapps/geoserver/WEB-INF/lib/gs-main-2.25.1.jar":         "x",
		"usr/local/tomcat/webapps/geoserver/WEB-INF/lib/struts2-core-custom.jar":    "x", // renamed, so nobody knows it
		"usr/local/tomcat/webapps/geoserver/WEB-INF/lib/spring-core-5.3.20.jar":     "x", // no row speaks about it
		"usr/local/tomcat/webapps/geoserver.war":                                    archive(t, false, "WEB-INF/lib/gs-main-2.25.1.jar", "x"),
		"usr/local/tomcat/webapps/shop.war":                                         archive(t, false, "WEB-INF/lib/struts2-core-2.5.25.jar", "x", "WEB-INF/web.xml", "x"),
		"srv/app/app.jar":                                                           archive(t, true, "BOOT-INF/lib/log4j-core-2.14.1.jar", "x", "BOOT-INF/lib/log4j-api-2.14.1.jar", "x", "BOOT-INF/lib/spring-beans-5.2.8.RELEASE.jar", "x", "BOOT-INF/lib/spring-cloud-gateway-server-3.1.0.jar", "x", "BOOT-INF/lib/spring-cloud-gateway-core-2.2.6.RELEASE.jar", "x", "BOOT-INF/lib/spring-data-commons-2.0.5.RELEASE.jar", "x"),
		"app/.venv/lib/python3.12/site-packages/langflow-1.2.0.dist-info/METADATA":  "Name: langflow\nVersion: 1.2.0\n",
		"app/.venv/lib/python3.12/site-packages/requests-2.31.0.dist-info/x":        "",
		"usr/local/lib/python3.11/site-packages/Apache_Airflow-1.10.10.dist-info/x": "",
		"usr/local/lib/node_modules/n8n/package.json":                               "{\n  \"name\": \"n8n\",\n  \"version\": \"1.120.0\",\n",
		"usr/local/lib/node_modules/n8n/node_modules/vite/package.json":             "{\n  \"version\": \"5.0.0\"\n", // the libraries of a program are its own business
		"node_modules/mongo-express/package.json":                                   "{\n  \"name\": \"mongo-express\",\n  \"version\": \"0.49.0\",\n",
		"srv/web/node_modules/next/package.json":                                    "{\n  \"name\": \"next\",\n  \"version\": \"15.2.2\"\n}",
		"srv/site/node_modules/next/package.json":                                   "{\n  \"name\": \"next\",\n  \"version\": \"15.0.4\"\n}",
		"srv/web/node_modules/@strapi/strapi/package.json":                          "{\n  \"version\": \"canary\"\n}",
		"etc/nginx/nginx.conf":                                                      "http { server { listen 80; root /srv/craft/web; } }\n",
		"srv/craft/web/index.php":                                                   "",
		"srv/craft/vendor/composer/installed.json":                                  installed,
	})
	canned := ps("/usr/bin/java -server -Dsolr.solr.home=/var/solr/data -jar start.jar --module=http", "java -Dspring.password=MARKER -jar /srv/app/app.jar", "/app/.venv/bin/python /app/.venv/bin/langflow run",
		"node /usr/local/bin/n8n", "node app", "node /srv/web/node_modules/next/dist/bin/next start")
	canned["ps -e -ww"] += "  120 next-server (v15.2.2)\n"
	canned["stat -c %n %N -- /proc/"] = "/proc/120/cwd '/proc/120/cwd' -> '/srv/site'\n/proc/100/cwd '/proc/100/cwd' -> '/opt/solr-8.3.0/server'\n/proc/104/cwd '/proc/104/cwd' -> '/node_modules/mongo-express'\n"
	for pid, target := range map[string]string{"100": "/opt/solr-8.3.0/server/solr-webapp/webapp/WEB-INF/lib/solr-core-8.3.0.jar", "101": "/srv/app/app.jar"} {
		canned["find -H /proc/"+pid+"/fd "] = "'/proc/" + pid + "/fd/3' -> '" + target + "'\n"
	}
	tr := newRooted(t, files, canned)
	if err := os.Symlink("/opt/solr-8.3.0", tr.root+"/opt/solr"); err != nil {
		t.Fatal(err)
	}
	parts, unknown := partsOf(t, tr, libraryKinds)
	sameLines(t, "parts", parts,
		"org.apache.solr:solr-core 8.3.0 /opt/solr-8.3.0/server/solr-webapp/webapp/WEB-INF/lib/solr-core-8.3.0.jar open",
		"org.geoserver:gs-main 2.25.1 /usr/local/tomcat/webapps/geoserver/WEB-INF/lib/gs-main-2.25.1.jar not open",
		"org.apache.struts:struts2-core 2.5.25 /usr/local/tomcat/webapps/shop.war!/WEB-INF/lib/struts2-core-2.5.25.jar not open",
		"org.apache.logging.log4j:log4j-core 2.14.1 /srv/app/app.jar!/BOOT-INF/lib/log4j-core-2.14.1.jar open", "org.springframework:spring-beans 5.2.8 /srv/app/app.jar!/BOOT-INF/lib/spring-beans-5.2.8.RELEASE.jar open",
		"org.springframework.cloud:spring-cloud-gateway-server 3.1.0 /srv/app/app.jar!/BOOT-INF/lib/spring-cloud-gateway-server-3.1.0.jar open",
		"org.springframework.cloud:spring-cloud-gateway-core 2.2.6 /srv/app/app.jar!/BOOT-INF/lib/spring-cloud-gateway-core-2.2.6.RELEASE.jar open",
		"org.springframework.data:spring-data-commons 2.0.5 /srv/app/app.jar!/BOOT-INF/lib/spring-data-commons-2.0.5.RELEASE.jar open",
		"langflow 1.2.0 /app/.venv/lib/python3.12/site-packages/langflow open", "requests 2.31.0 /app/.venv/lib/python3.12/site-packages/requests", "apache-airflow 1.10.10 /usr/local/lib/python3.11/site-packages/apache-airflow",
		"n8n 1.120.0 /usr/local/lib/node_modules/n8n open", "mongo-express 0.49.0 /node_modules/mongo-express", "next 15.2.2 /srv/web/node_modules/next open", "next 15.0.4 /srv/site/node_modules/next open", "@strapi/strapi  /srv/web/node_modules/@strapi/strapi why: the file says no version",
		"craftcms/cms 4.4.14 /srv/craft/vendor/craftcms/cms", "facade/ignition 2.5.1 /srv/craft/vendor/facade/ignition", "yiisoft/yii2  /srv/craft/vendor/yiisoft/yii2 why: its version is written in a form that the engine does not know")
	sameLines(t, "unknown", unknown)
	if n := strings.Count(strings.Join(tr.lines, "\n"), "ps -e -ww"); n != 1 {
		t.Errorf("the processes were listed %d times", n)
	}
}

// A home directory and a directory full of data are not searched, only the archive that runs.
func TestLibrariesInWideDirectories(t *testing.T) {
	boot := archive(t, true, "BOOT-INF/lib/struts2-core-2.5.25.jar", "x")
	canned := ps("java -jar /app.jar", "java -jar /home/anna/shop.jar", "java -jar tool.jar", "java -cp /opt/db/lib/db.jar Main", "java -jar lib/run.jar")
	canned["stat -c %n %N -- /proc/"] = "/proc/102/cwd '/proc/102/cwd' -> '/home/bob'\n/proc/103/cwd '/proc/103/cwd' -> '/data/rows'\n/proc/104/cwd '/proc/104/cwd' -> '/srv/x'\n"
	tr := newRooted(t, host(map[string]string{
		"app.jar": boot, "home/anna/shop.jar": boot, "home/anna/old/struts2-core-2.3.1.jar": "x", "home/bob/tool.jar": boot, "home/bob/w/struts2-core-2.3.1.jar": "x",
		"data/rows/struts2-core-2.3.1.jar": "x", "opt/db/lib/db.jar": "x", "opt/db/lib/struts2-core-6.3.0.jar": "x", "srv/x/lib/run.jar": boot,
	}), canned)
	parts, unknown := partsOf(t, tr, []model.PartKind{model.PartMaven})
	const inside = "!/BOOT-INF/lib/struts2-core-2.5.25.jar"
	sameLines(t, "parts", parts, "org.apache.struts:struts2-core 2.5.25 /app.jar"+inside+" not open", "org.apache.struts:struts2-core 2.5.25 ~/shop.jar"+inside+" not open", "org.apache.struts:struts2-core 2.5.25 ~/tool.jar"+inside+" not open",
		"org.apache.struts:struts2-core 2.5.25 /srv/x/lib/run.jar"+inside+" not open", "org.apache.struts:struts2-core 6.3.0 /opt/db/lib/struts2-core-6.3.0.jar not open")
	sameLines(t, "unknown", unknown)
}

func TestLibrariesThatCannotBeSeen(t *testing.T) {
	tr := newRooted(t, host(map[string]string{"srv/a/app.jar": "no archive", "srv/b/shop.ear": archive(t, false, "web.war", "x")}),
		ps("java -jar /srv/a/app.jar", "java -Djboss.home.dir=/srv/b x"))
	parts, unknown := partsOf(t, tr, libraryKinds)
	sameLines(t, "parts", parts)
	sameLines(t, "unknown", unknown, "parts.maven: /srv/a/app.jar cannot be looked into: it is no archive that can be read; /srv/b/shop.ear holds web.war, and an archive in an archive is not opened")

	if os.Getuid() == 0 {
		if err := os.Chmod(tr.root+"/srv/b", 0o700); err != nil {
			t.Fatal(err)
		}
		_, unknown = partsOf(t, tr, []model.PartKind{model.PartMaven})
		if len(unknown) != 1 || !strings.Contains(unknown[0], "not every library of the applications can be listed: /srv/b: permission denied") {
			t.Errorf("%q", unknown)
		}
	}
	// An ordinary account does not see the directory of a process of others.
	tr = newRooted(t, host(nil), ps("next-server (v15.2.2)", "node server.js", "java -jar start.jar", "java -Dcatalina.base=/srv/none x", "python app.py", "/srv/v/bin/python app.py"))
	process(t, tr, 102, 2000, "", "")
	_, unknown = partsOf(t, tr, libraryKinds)
	sameLines(t, "no directory", unknown, "parts.maven: 1 processes of Java name no directory with libraries, and this account is not told which files they have open, so their libraries were not looked for", "parts.npm: this account is not told the working directory of processes (2), so their libraries were not looked for",
		"parts.pypi: this account is not told the working directory of processes (1), so their libraries were not looked for")
	_, unknown = partsOf(t, newRooted(t, host(nil), map[string]string{"ps -e -ww": "  77 sshd: scan\n"}), []model.PartKind{model.PartNPM})
	sameLines(t, "own processes only", unknown, "parts.npm: this account cannot see the processes of others, so the libraries of what they run can be missing")
}

// What find says about directories that it could not enter. The scanner starts it with its
// whole path on its own machine, and by its name over SSH.
func TestWhatFindSays(t *testing.T) {
	for text, want := range map[string]string{
		"": "",
		"find: '/opt/tomcat/webapps': Permission denied\n":                                                                              "/opt/tomcat/webapps",
		"/usr/bin/find: '/opt/tomcat/lib': Permission denied\n/usr/bin/find: '/opt/tomcat/webapps': Permission denied\n":                "/opt/tomcat/lib",
		"find: ‘/srv/a b’: Permission denied\n":                                                                                         "/srv/a b",
		"find: /srv/x: Permission denied\n":                                                                                             "/srv/x", // BusyBox
		"find: '/srv/none': No such file or directory\n":                                                                                "",
		"/bin/find: '/srv/none': No such file or directory\nfind: '/srv/x': Input/output error\n":                                       "Input/output error",
		"find: '/srv/none': No such file or directory\nfind: File system loop detected; '/srv/x' is part of the same loop as '/srv'.\n": "loop",
	} {
		err := findError(text)
		if (err == nil) != (want == "") || err != nil && !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v", text, err)
		}
	}
}

// Links: pnpm keeps a package elsewhere, and somebody can put a link to a secret file.
func TestLibrariesBehindLinks(t *testing.T) {
	tr := newRooted(t, host(map[string]string{
		"srv/web/node_modules/.pnpm/next@15.2.2/node_modules/next/package.json": "{\n  \"version\": \"15.2.2\"\n}", "srv/web/node_modules/vite/x": "", "srv/web/server.js": "",
		"root/secret": "{\n  \"version\": \"5.0.0\"\n}", "etc/nginx/nginx.conf": "root /srv/shop/web;\nroot /srv/bad;\n", "srv/shop/web/x": "", "srv/bad/vendor/composer/x": "",
		"srv/shared/vendor/composer/installed.json": "[{\n\"name\": \"october/system\",\n\"version\": \"v1.0.471\"\n}]",
	}), ps("node /srv/web/server.js"))
	for from, to := range map[string]string{"/srv/web/node_modules/next": ".pnpm/next@15.2.2/node_modules/next", "/srv/web/node_modules/vite/package.json": "../../../../root/secret",
		"/srv/shop/vendor": "../shared/vendor", "/srv/bad/vendor/composer/installed.json": "../../../../root/secret"} {
		if err := os.Symlink(to, tr.root+from); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(tr.root+"/opt/tomcat/webapps", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../../../root/secret", tr.root+"/opt/tomcat/webapps/x.war"); err != nil {
		t.Fatal(err)
	}
	parts, unknown := partsOf(t, tr, libraryKinds)
	sameLines(t, "parts", parts, "next 15.2.2 /srv/web/node_modules/next", "october/system 1.0.471 /srv/shop/vendor/october/system")
	sameLines(t, "unknown", unknown, "parts.maven: /opt/tomcat/webapps/x.war is a link to another file, and was not read", "parts.npm: /srv/web/node_modules/vite/package.json is a link to another file, and was not read", "parts.composer: /srv/bad/vendor/composer/installed.json is a link to another file, and was not read")
}

// A library of a package of the distribution is judged by the distribution.
func TestLibraryOfAPackage(t *testing.T) {
	canned := ps("/usr/bin/java -cp /usr/share/tomcat9/bin/bootstrap.jar:/usr/share/java/struts2-core-2.5.25.jar x")
	canned["dpkg-query -S"] = "libstruts2-java: /usr/share/java/struts2-core-2.5.25.jar\n"
	parts, _ := partsOf(t, newRooted(t, host(map[string]string{"usr/share/java/struts2-core-2.5.25.jar": "x"}), canned), libraryKinds)
	sameLines(t, "parts", parts, "org.apache.struts:struts2-core 2.5.25 /usr/share/java/struts2-core-2.5.25.jar package: libstruts2-java not open")
}

func TestNamesInAnArchive(t *testing.T) {
	text := archive(t, false, "a/b.jar", "x", "WEB-INF/lib/c-1.jar", strings.Repeat("y", 5000))
	for _, cut := range []int{0, 60} { // the whole file, and its end alone
		got, err := directoryNames([]byte(text[cut:]), int64(len(text)))
		if err != nil || strings.Join(got, " ") != "a/b.jar WEB-INF/lib/c-1.jar" {
			t.Errorf("%d: %q %v", cut, got, err)
		}
	}
	if _, err := directoryNames([]byte(text[len(text)-30:]), int64(len(text))); err == nil {
		t.Error("a list whose beginning is missing was read")
	}
	if _, err := directoryNames([]byte("PK\x05\x06"), 4); err == nil {
		t.Error("an end without a list was read")
	}
}

func FuzzDirectoryNames(f *testing.F) {
	f.Add([]byte("PK\x01\x02"), int64(4))
	f.Add([]byte("PK\x05\x06aaaaaaaaaaaaaaaaaaaaaaaaaaaa"), int64(400))
	f.Fuzz(func(t *testing.T, data []byte, size int64) {
		for _, name := range func() []string { n, _ := directoryNames(data, size); return n }() {
			if strings.ContainsAny(name, "\n\x00") {
				t.Errorf("%q", name)
			}
		}
	})
}

// What a server with twenty programs costs. The numbers stand in docs/LIMITS.md.
func TestCostOfTwentyPrograms(t *testing.T) {
	files := host(map[string]string{
		"srv/wiki/" + webappPom: fmt.Sprintf(confluencePom, "8.5.3"), "home/papercut/server/version.txt": papercutText,
		"opt/TeamCity/bin/teamcity-server.sh": "x", "opt/TeamCity/webapps/ROOT/WEB-INF/lib/build-version.jar": archive(t, false, "serverVersion.properties.xml", teamcityXML),
		"opt/tomcat/lib/catalina.jar": "x", "opt/tomcat/RELEASE-NOTES": "  Apache Tomcat Version 9.0.80\n" + strings.Repeat("x", 7000), "opt/java/openjdk/release": "JAVA_VERSION=\"17.0.18\"\n",
		"opt/jdk8/release": "JAVA_VERSION=\"1.8.0_402\"\n", "opt/ManageEngine/ServiceDesk/conf/buildInfo.xml": "<SERVICEDESK_DATA>\n\t<BUILD number=\"14300\"/>\n", "usr/local/nagiosxi/var/xiversion": "full=5.7.5\n",
		"opt/connect/extensions/http/destination.xml":                                            "<mirthVersion>4.4.0</mirthVersion>",
		"opt/sonatype/nexus/system/org/sonatype/nexus/assemblies/nexus-base-feature/3.21.1-01/x": "", "opt/wso2am-4.0.0/repository/conf/carbon.xml": "x",
		"opt/tomcat/webapps/roller/WEB-INF/classes/roller-version.properties": "ro.version=6.1.4\n", "opt/tomcat/webapps/geoserver/WEB-INF/lib/gs-main-2.25.1.jar": "x",
		"var/www/a/administrator/manifests/files/joomla.xml": "<version>4.2.7</version>", "var/www/b/core/lib/Drupal.php": "  const VERSION = '10.2.5';\n", "var/www/c/inc/define.php": "define('GLPI_VERSION', '10.0.2');\n",
		"var/www/d/vendor/composer/installed.json": "\"name\": \"craftcms/cms\",\n \"version\": \"4.4.14\"" + strings.Repeat(" ", 260<<10),
		"etc/nginx/nginx.conf":                     "root /var/www;\n", "app/.venv/lib/python3.12/site-packages/langflow-1.2.0.dist-info/x": "", "usr/local/lib/node_modules/n8n/package.json": "{\n  \"version\": \"1.120.0\",\n",
	})
	for i := range 300 {
		files[fmt.Sprintf("opt/tomcat/webapps/geoserver/WEB-INF/lib/library-with-a-usual-name-%d.0.jar", i)] = "x"
		files[fmt.Sprintf("app/.venv/lib/python3.12/site-packages/package_%d-1.0.dist-info/x", i)] = ""
	}
	files["var/lib/dpkg/status"] += fmt.Sprintf(dpkgEntry, "gitlab-ee", "16.7.2-ee.0") + fmt.Sprintf(dpkgEntry, "mongodb-org-server", "7.0.50")
	lines := []string{fmt.Sprintf(confluenceRun, "/srv/wiki"), "java -Dcatalina.base=/opt/tomcat -Dcatalina.home=/opt/tomcat org.apache.catalina.startup.Bootstrap start", "java -Dkaraf.home=/opt/sonatype/nexus org.sonatype.nexus.karaf.NexusMain",
		"java -cp /opt/connect/mirth-server-launcher.jar com.mirth.connect.server.launcher.MirthLauncher", "java -Dcarbon.home=/opt/wso2am-4.0.0 -cp /opt/wso2am-4.0.0/bin/x.jar org.wso2.carbon.bootstrap.Bootstrap",
		"/home/papercut/server/bin/linux-x64/pc-app", "/app/.venv/bin/python /app/.venv/bin/langflow run", "node /usr/local/bin/n8n"}
	for i := range 200 {
		lines = append(lines, fmt.Sprintf("/usr/sbin/some-daemon --with --some options --number %d", i))
	}
	tr := newRooted(t, files, ps(lines...))
	facts, err := Collect(t.Context(), tr, nil)
	if err != nil {
		t.Fatal(err)
	}
	commands, size := tr.count, tr.bytes
	all := func(model.PartKind) bool { return true }
	if err := Parts(t.Context(), tr, facts, all, func(model.PartKind, string) bool { return true }); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, p := range facts.Parts {
		if p.Version != "" && !strings.HasPrefix(p.Name, "package-") {
			seen[p.Name] = true
		}
	}
	t.Log(sortedKeys(seen))
	t.Logf("%d programs and libraries. Before: %d commands and %d bytes. For the programs and libraries: %d more commands and %d more bytes", len(seen), commands, size, tr.count-commands, tr.bytes-size)
	if len(seen) < 20 || tr.count-commands > 60 || tr.bytes-size > 1<<20 {
		t.Errorf("%d programs, %d commands, %d bytes:\n%s", len(seen), tr.count-commands, tr.bytes-size, strings.Join(tr.lines[commands:], "\n"))
	}
}
