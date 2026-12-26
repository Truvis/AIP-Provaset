package collect

import (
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
		"srv/app/app.jar":                                                           archive(t, true, "BOOT-INF/lib/spring-cloud-gateway-server-3.1.0.jar", "x", "BOOT-INF/lib/spring-data-commons-2.0.5.RELEASE.jar", "x"),
		"app/.venv/lib/python3.12/site-packages/langflow-1.2.0.dist-info/METADATA":  "Name: langflow\nVersion: 1.2.0\n",
		"app/.venv/lib/python3.12/site-packages/requests-2.31.0.dist-info/x":        "",
		"usr/local/lib/python3.11/site-packages/Apache_Airflow-1.10.10.dist-info/x": "",
		"usr/local/lib/node_modules/n8n/package.json":                               "{\n  \"name\": \"n8n\",\n  \"version\": \"1.120.0\",\n",
		"usr/local/lib/node_modules/n8n/node_modules/vite/package.json":             "{\n  \"version\": \"5.0.0\"\n", // the libraries of a program are its own business
		"node_modules/mongo-express/package.json":                                   "{\n  \"name\": \"mongo-express\",\n  \"version\": \"0.49.0\",\n",
		"srv/web/node_modules/next/package.json":                                    "{\n  \"name\": \"next\",\n  \"version\": \"15.2.2\"\n}",
		"srv/web/node_modules/@strapi/strapi/package.json":                          "{\n  \"version\": \"canary\"\n}",
		"etc/nginx/nginx.conf":                                                      "server {\n  root /srv/craft/web;\n}\n",
		"srv/craft/web/index.php":                                                   "",
		"srv/craft/vendor/composer/installed.json":                                  installed,
	})
	canned := ps("/usr/bin/java -server -Dsolr.solr.home=/var/solr/data -jar start.jar --module=http", "java -Dspring.password=MARKER -jar /srv/app/app.jar", "/app/.venv/bin/python /app/.venv/bin/langflow run",
		"node /usr/local/bin/n8n", "node app", "node /srv/web/node_modules/next/dist/bin/next start")
	canned["stat -c %n %N -- /proc/"] = "/proc/100/cwd '/proc/100/cwd' -> '/opt/solr-8.3.0/server'\n/proc/104/cwd '/proc/104/cwd' -> '/node_modules/mongo-express'\n"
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
		"org.springframework.cloud:spring-cloud-gateway-server 3.1.0 /srv/app/app.jar!/BOOT-INF/lib/spring-cloud-gateway-server-3.1.0.jar open",
		"org.springframework.data:spring-data-commons 2.0.5 /srv/app/app.jar!/BOOT-INF/lib/spring-data-commons-2.0.5.RELEASE.jar open",
		"langflow 1.2.0 /app/.venv/lib/python3.12/site-packages/langflow open", "requests 2.31.0 /app/.venv/lib/python3.12/site-packages/requests", "apache-airflow 1.10.10 /usr/local/lib/python3.11/site-packages/apache-airflow",
		"n8n 1.120.0 /usr/local/lib/node_modules/n8n open", "mongo-express 0.49.0 /node_modules/mongo-express", "next 15.2.2 /srv/web/node_modules/next open", "@strapi/strapi  /srv/web/node_modules/@strapi/strapi why: the file says no version",
		"craftcms/cms 4.4.14 /srv/craft/vendor/craftcms/cms", "facade/ignition 2.5.1 /srv/craft/vendor/facade/ignition", "yiisoft/yii2  /srv/craft/vendor/yiisoft/yii2 why: its version is written in a form that the engine does not know")
	sameLines(t, "unknown", unknown)
	if n := strings.Count(strings.Join(tr.lines, "\n"), "ps -e -ww"); n != 1 {
		t.Errorf("the processes were listed %d times", n)
	}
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
	_, unknown = partsOf(t, newRooted(t, host(nil), map[string]string{"ps -e -ww": "  77 sshd: scan\n"}), []model.PartKind{model.PartNPM})
	sameLines(t, "own processes only", unknown, "parts.npm: this account cannot see the processes of others, so the libraries of what they run can be missing")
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
