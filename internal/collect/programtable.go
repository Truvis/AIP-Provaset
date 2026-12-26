package collect

import (
	"regexp"
	"strings"
)

// The closed table of programs that no distribution packages. Each path, name and pattern
// has its source beside it:
//
//	real    seen in the program itself: the image or the installer that is named, 2026-12
//	doc     named in the documentation of the maker at the address, and not seen
//
// The names are those of the rows (pipeline/provaforge/programs/table.yaml).

var (
	// a version of numbers between dots
	dottedRE = regexp.MustCompile(`^([0-9]+(?:\.[0-9]+){0,5})$`)
	// the package of a maker: a version without a revision, or with a plain one. What a
	// distribution builds has its own mark in it ("+dfsg", ".el8").
	makerPlainRE = regexp.MustCompile(`^(?:1:)?([0-9]+(?:\.[0-9]+){1,4})(?:-[0-9](?:\.[0-9])?)?$`)
)

// java6RE is the version in the manifest of a jar of Java 5 and 6, with its update.
var java6RE = regexp.MustCompile(`(?m)^Implementation-Version: (1\.[4-6]\.[0-9][_-][0-9]{1,3})\s*$`)

// manageBuildRE is the build in the file buildInfo.xml of ManageEngine.
var manageBuildRE = regexp.MustCompile(`<BUILD number="([0-9]{4,6})"`)

func exactly(names ...string) *regexp.Regexp {
	return regexp.MustCompile(`^(?:` + strings.Join(names, "|") + `)$`)
}

// javaForm writes "1.8.0_202" as "8.0.202". From Java 9 on the version is written plainly.
func javaForm(v string) string {
	m := regexp.MustCompile(`^1\.([1-8])\.([0-9])(?:[_-]([0-9]{1,3}))?$`).FindStringSubmatch(v)
	if m == nil {
		return v
	}
	if m[3] == "" {
		m[3] = "0"
	}
	return m[1] + "." + m[2] + "." + strings.TrimLeft(m[3][:len(m[3])-1], "0") + m[3][len(m[3])-1:]
}

// zimbraForm writes "8.8.15.p35" as "8.8.15-P35". versionOf puts the dot between the two.
func zimbraForm(v string) string { return strings.Replace(v, ".p", "-P", 1) }

// programTable is the table.
var programTable = []programEntry{
	{
		// real: atlassian/confluence:8.5.3. The version stands in the pom.properties of the
		// web application. The directory is closed to other accounts in that image.
		// doc: https://confluence.atlassian.com/doc/confluence-home-and-other-important-directories-590259707.html
		name: "confluence-data-center", title: "Atlassian Confluence",
		runs:  regexp.MustCompile(`-Dconfluence\.context\.path|-DConfluenceHomeLogAppender|/confluence/WEB-INF/|start-confluence\.sh|\bconfluence\.home=`),
		usual: []string{"/opt/atlassian/confluence*", "/usr/local/confluence", "/opt/confluence*"},
		files: []versionFile{{
			file:    "confluence/META-INF/maven/com.atlassian.confluence/confluence-webapp/pom.properties",
			version: regexp.MustCompile(`(?m)^version=([0-9]+(?:\.[0-9]+){1,3}(?:-(?:m|M|rc|beta)[0-9]+)?)\s*$`), found: "manifest",
		}},
	},
	{
		// real: jetbrains/teamcity-server:2023.11.3 and 2026.3 have build-version.jar (4 KB)
		// with the version. 2019.2.4 to 2022.04.7 have only the file BUILD_<number>.
		// doc: https://www.jetbrains.com/help/teamcity/teamcity-home-directory.html
		name: "teamcity", title: "JetBrains TeamCity",
		runs:  regexp.MustCompile(`-Dteamcity\.configuration\.path|teamcity-server(?:-restarter)?\.(?:sh|jar)|teamcity-server-log4j`),
		usual: []string{"/opt/TeamCity*", "/opt/teamcity*", "/opt/JetBrains/TeamCity*"},
		mark:  "bin/teamcity-server.sh",
		files: []versionFile{
			{
				file: "webapps/ROOT/WEB-INF/lib/build-version.jar", member: "serverVersion.properties.xml",
				version: regexp.MustCompile(`<entry key="Display_Version">([0-9]+(?:\.[0-9]+){1,3})`), found: "manifest",
			},
			{file: "BUILD_*", inName: true, version: regexp.MustCompile(`^BUILD_([0-9]{4,7})$`), form: func(build string) string { return teamcityVersions()[build] }, found: "file-name"},
		},
	},
	{
		// real: the installer pcng-setup-22.0.5.63914.sh of cdn1.papercut.com holds
		// server/version.txt with three lines version-major, version-minor and version-patch.
		// The home of the account "papercut" is the directory that the maker recommends:
		// doc: https://www.papercut.com/help/manuals/ng-mf/chapters/installation-on-linux-cups-and-samba/
		name: "papercut", title: "PaperCut NG/MF",
		runs:  regexp.MustCompile(`pc-app-server|papercut-app-server|/server/lib/pcng-server|\bpcng-server-[0-9]`),
		usual: []string{"/home/papercut", "/opt/papercut", "/usr/local/papercut", "/home/papercut-ng"},
		files: []versionFile{{
			file:    "server/version.txt",
			version: regexp.MustCompile(`(?ms)^version-major=([0-9]+)\s*$.*?^version-minor=([0-9]+)\s*$.*?^version-patch=([0-9]+)\s*$`), found: "version-file",
		}},
	},
	{
		// doc: the directory and the unit: https://guides.simple-help.com/install---linux and
		// /kb---installing-the-simplehelp-server-as-a-daemon-or-service-on-linux
		// doc: startup.log in the directory of the server is not encrypted: /administrator-guide
		// doc: "[SimpleHelp] Server Version v5.4.10" and "[SimpleHelp] Patch 070125":
		// /kb---security-vulnerabilities-01-2025. That these lines stand in startup.log and
		// not only in the log of the running server was not seen.
		name: "simplehelp", title: "SimpleHelp",
		runs:  regexp.MustCompile(`shelp-jar-with-dependencies\.jar|secure_shelp\.jar|(?i:/simplehelp(?:/|\s|$))`),
		usual: []string{"/opt/SimpleHelp", "/opt/simplehelp"},
		mark:  "serverstart.sh",
		files: []versionFile{{file: "startup.log", version: regexp.MustCompile(`Server Version v([0-9]+(?:\.[0-9]+){1,3})`), last: true, found: "log"}},
		patches: func(text string) []string {
			// Only what came after the last start counts.
			if at := strings.LastIndex(text, "Server Version v"); at >= 0 {
				text = text[at:]
			}
			if strings.Contains(text, "Patch 070125") {
				return []string{"Patch 070125"}
			}
			return []string{}
		},
	},
	{
		// real: JAVA_VERSION in the file release of eclipse-temurin 17 and of the Java 11
		// in PaperCut, and "1.7.0_352" in zulu7.56.0.11-ca-jdk7.0.352 of cdn.azul.com. Java 6 has
		// no such file: there the manifest of jce.jar says it ("1.6.0-119" in
		// zulu6.22.0.3-jdk6.0.119). Whether the jce.jar of Oracle names its update was not seen.
		// doc: https://openjdk.org/jeps/223 for the forms "1.8.0_74" and "9.0.4"
		name: "java", title: "Java",
		runs: regexp.MustCompile(`^(?:/\S*/)?java(?:\s|$)`), file: true,
		usual: []string{"/usr/java/*", "/usr/lib/jvm/*", "/opt/java/*", "/opt/jdk*", "/opt/jre*", "/usr/local/jdk*", "/usr/local/jre*", "/usr/local/java*"},
		files: []versionFile{
			{file: "release", version: regexp.MustCompile(`(?m)^JAVA_VERSION="([0-9][0-9._]{0,20})"`), form: javaForm, found: "version-file"},
			{file: "jre/lib/jce.jar", member: "META-INF/MANIFEST.MF", version: java6RE, form: javaForm, found: "manifest"},
			{file: "lib/jce.jar", member: "META-INF/MANIFEST.MF", version: java6RE, form: javaForm, found: "manifest"},
		},
	},
	// --- packages of the maker, and the same programs from an archive ---
	{
		// doc: the names and builds of zimbra-patch stand in the notes of each release, for
		// example https://wiki.zimbra.com/wiki/Zimbra_Releases/9.0.0/P41 ("9.0.0.1724300725.p41-2")
		// and /10.1.1 ("10.1.1.1724988106-2"). real: the same form in the package list of
		// https://repo.zimbra.com/apt/90/dists/focal/. A machine that never got a patch has
		// only zimbra-core, whose form (8.8.15.GA.3869) was not checked.
		name: "zimbra", title: "Zimbra Collaboration",
		packages: []makerPackage{
			{name: exactly("zimbra-patch"), version: regexp.MustCompile(`^([0-9]{1,2}\.[0-9]\.[0-9]{1,2})\.[0-9]{9,11}(?:\.(p[0-9]{1,3}))?-`), form: zimbraForm},
			{name: exactly("zimbra-core"), version: regexp.MustCompile(`^([0-9]{1,2}\.[0-9]\.[0-9]{1,2})\.GA`)},
		},
	},
	{
		// doc: https://docs.gitlab.com/update/package/ ("gitlab-ee=16.2.3-ee.0")
		name: "gitlab", title: "GitLab",
		packages: []makerPackage{{name: exactly("gitlab-ee", "gitlab-ce"), version: regexp.MustCompile(`^([0-9]+\.[0-9]+\.[0-9]+)-(?:ee|ce)\.[0-9]+`)}},
	},
	{
		// real: jenkins/jenkins:2.440.1 has /usr/share/jenkins/jenkins.war with Jenkins-Version
		// in its manifest. doc: https://www.jenkins.io/doc/book/installing/linux/ for the package
		// and /usr/share/java/jenkins.war. Red Hat builds a package of this name with another
		// form of version (2.440.3.1716387933-3.el8), and its own rows decide about it.
		name: "jenkins", title: "Jenkins",
		runs:     regexp.MustCompile(`jenkins\.war`),
		usual:    []string{"/usr/share/jenkins", "/usr/share/java", "/opt/jenkins"},
		files:    []versionFile{{file: "jenkins.war", member: "META-INF/MANIFEST.MF", version: regexp.MustCompile(`(?m)^Jenkins-Version: ([0-9]+\.[0-9]+(?:\.[0-9]+)?)\s*$`), found: "manifest"}},
		packages: []makerPackage{{name: exactly("jenkins"), version: regexp.MustCompile(`^([0-9]\.[0-9]{1,4}(?:\.[0-9]{1,2})?)(?:-1\.[0-9])?$`)}},
	},
	{
		// real: plexmediaserver 1.43.6.11212-fa660d0cd in plexinc/pms-docker
		name: "plex-media-server", title: "Plex Media Server",
		packages: []makerPackage{{name: exactly("plexmediaserver"), version: regexp.MustCompile(`^([0-9]+(?:\.[0-9]+){3})-[0-9a-f]{7,}`)}},
	},
	{
		// real: lib/elasticsearch-7.17.0.jar in the image 7.17.0 of docker.elastic.co. The name is enough.
		// doc: https://www.elastic.co/guide/en/elasticsearch/reference/current/deb.html for the package
		name: "elasticsearch", title: "Elasticsearch",
		runs:     regexp.MustCompile(`org\.elasticsearch\.(?:bootstrap|server)|-Des\.path\.home=|/elasticsearch-[0-9.]+/bin/`),
		usual:    []string{"/usr/share/elasticsearch", "/opt/elasticsearch*", "/usr/local/elasticsearch*"},
		mark:     "bin/elasticsearch",
		files:    []versionFile{{file: "lib/elasticsearch-[0-9]*.jar", inName: true, version: regexp.MustCompile(`^elasticsearch-([0-9]+(?:\.[0-9]+){1,2})\.jar$`), found: "file-name"}},
		packages: []makerPackage{{name: exactly("elasticsearch", "elasticsearch-oss"), version: makerPlainRE}},
	},
	{
		// real: package.json in the image 7.17.0 of docker.elastic.co
		// doc: https://www.elastic.co/guide/en/kibana/current/deb.html for the package
		name: "kibana", title: "Kibana",
		runs:     regexp.MustCompile(`/kibana[^ /]*/(?:bin/\.\./)?(?:node|src|bin)/|/kibana/dist`),
		usual:    []string{"/usr/share/kibana", "/opt/kibana*", "/usr/local/kibana*"},
		mark:     "bin/kibana",
		files:    []versionFile{{file: "package.json", version: regexp.MustCompile(`(?m)^\s*"version":\s*"([0-9]+(?:\.[0-9]+){1,2})"`), found: "manifest"}},
		packages: []makerPackage{{name: exactly("kibana", "kibana-oss"), version: makerPlainRE}},
	},
	{
		// real: webmin 1.920 as rpm: the file version, webmin-init beside it (Usermin has the
		// same file version and usermin-init), and /etc/init.d/webmin
		// doc: https://webmin.com/download/ for the directories of the packages
		name: "webmin", title: "Webmin",
		runs:     regexp.MustCompile(`/miniserv\.pl .*?/etc/webmin/|/etc/webmin/`),
		usual:    []string{"/usr/share/webmin", "/usr/libexec/webmin", "/usr/local/webmin*", "/opt/webmin*"},
		mark:     "webmin-init",
		files:    []versionFile{{file: "version", version: regexp.MustCompile(`^([0-9]\.[0-9]{2,3})\s*$`), found: "version-file"}},
		packages: []makerPackage{{name: exactly("webmin"), version: regexp.MustCompile(`^([0-9]\.[0-9]{2,3})(?:-[0-9])?$`)}},
	},
	{
		// doc: https://www.ibm.com/docs/en/aspera-faspex/4.4?topic=installation-installing-faspex
		// names the rpm. The form of its version was not seen.
		name: "aspera-faspex", title: "IBM Aspera Faspex",
		packages: []makerPackage{{name: exactly("ibm-aspera-faspex", "aspera-faspex"), version: regexp.MustCompile(`^([0-9]\.[0-9]\.[0-9]{1,2})(?:[.-]|$)`)}},
	},
	{
		// real: RELEASE-NOTES beside lib/catalina.jar in the image tomcat:9.0.80
		// doc: https://tomcat.apache.org/tomcat-9.0-doc/RUNNING.txt
		name: "tomcat", title: "Apache Tomcat", part: true,
		runs:  regexp.MustCompile(`org\.apache\.catalina\.startup\.Bootstrap|\bcatalina\.(?:sh|home)`),
		usual: []string{"/usr/local/tomcat*", "/opt/tomcat*", "/opt/apache-tomcat*", "/usr/local/apache-tomcat*", "/usr/share/tomcat*"},
		mark:  "lib/catalina.jar",
		files: []versionFile{{file: "RELEASE-NOTES", version: regexp.MustCompile(`(?m)^\s*Apache Tomcat Version ([0-9]+\.[0-9]+\.[0-9]+(?:[.-]M[0-9]{1,2})?)\s*$`), found: "version-file"}},
	},

	// --- web applications and control panels ---
	{
		// real: apache-ofbiz-18.12.12.zip. The file VERSION in it says "18.12" and no other
		// file says more, so the release is known only while the directory has the name that
		// the archive gives it.
		name: "ofbiz", title: "Apache OFBiz",
		runs:  regexp.MustCompile(`org\.apache\.ofbiz|/ofbiz[^ /]*\.jar|\bofbiz\.jar`),
		usual: []string{"/opt/ofbiz*", "/opt/apache-ofbiz*", "/usr/share/ofbiz*", "/usr/local/apache-ofbiz*"},
		mark:  "framework/base/config",
		files: []versionFile{
			{ofDir: true, version: regexp.MustCompile(`^apache-ofbiz-([0-9]{2}\.[0-9]{2}\.[0-9]{2})$`), found: "file-name"},
			{file: "VERSION", version: regexp.MustCompile(`^([0-9]{2}\.[0-9]{2}\.[0-9]{2})\s*$`), found: "version-file"},
		},
	},
	{
		// real: drupal:10.2.5 (core/lib/Drupal.php) and drupal:7.98 (includes/bootstrap.inc)
		name: "drupal", title: "Drupal", web: true,
		mark: "", files: []versionFile{
			{file: "core/lib/Drupal.php", version: regexp.MustCompile(`(?m)^\s*const VERSION = '([0-9]+\.[0-9]+\.[0-9]+(?:-(?:alpha|beta|rc)[0-9]+)?)';`), found: "version-file"},
			{file: "includes/bootstrap.inc", version: regexp.MustCompile(`(?m)^define\('VERSION', '([0-9]+\.[0-9]+)'\);`), found: "version-file"},
		},
	},
	{
		// real: basedir/var/xiversion in the installers xi-5.7.5 and xi-2026R2.1.1 of
		// assets.nagios.com, which copy it to /usr/local/nagiosxi/var
		name: "nagiosxi", title: "Nagios XI",
		usual: []string{"/usr/local/nagiosxi"},
		files: []versionFile{{file: "var/xiversion", version: regexp.MustCompile(`(?m)^full=([0-9]+(?:R[0-9]+)?(?:\.[0-9]+){0,3})\s*$`), found: "version-file"}},
	},
	{
		// doc: https://support.cpanel.net/hc/en-us/community/posts/24409295296279-No-version-number-on-server
		// ("11.120.0.11"). Not seen: cPanel has no free edition.
		name: "cpanel", title: "cPanel & WHM",
		usual: []string{"/usr/local/cpanel"},
		files: []versionFile{{file: "version", version: regexp.MustCompile(`^(?:11\.)?([0-9]{2,3}\.[0-9]\.[0-9]{1,3})\s*$`), form: func(v string) string { return "11." + v }, found: "version-file"}},
	},
	{
		// real: resources/admin/include/version.php in cwp-el7-0.9.8.1146.zip and -2.0.87.zip
		// of static.cdn-cwp.com, which the installer unpacks in /usr/local/cwpsrv/htdocs
		name: "centos-web-panel", title: "CWP Control Web Panel",
		usual: []string{"/usr/local/cwpsrv/htdocs"},
		files: []versionFile{{file: "resources/admin/include/version.php", version: regexp.MustCompile(`\$webpanel_version = "([0-9]+(?:\.[0-9]+){1,3})"`), found: "version-file"}},
	},
	{
		// real: version.txt in the source of the maker, {"version":"3.0","build":22}, and its
		// upgrade.py names /usr/local/CyberCP/version.txt: https://github.com/usmannasir/cyberpanel
		name: "cyberpanel", title: "CyberPanel",
		usual: []string{"/usr/local/CyberCP"},
		files: []versionFile{{file: "version.txt", version: regexp.MustCompile(`^\s*\{\s*"version":\s*"([0-9]+\.[0-9]+)",\s*"build":\s*"?([0-9]+)`), found: "version-file"}},
	},
	{
		// real: the program that writes both files, advanced/Scripts/updatecheck.sh of
		// https://github.com/pi-hole/pi-hole, in v4.3.2 (localversions: core, web, FTL) and today
		name: "pi-hole-web", title: "Pi-hole web interface",
		usual: []string{"/etc/pihole"},
		files: []versionFile{
			{file: "versions", version: regexp.MustCompile(`(?m)^WEB_VERSION=v([0-9]+(?:\.[0-9]+){1,2})`), found: "version-file"},
			{file: "localversions", version: regexp.MustCompile(`^v\S+ v([0-9]+(?:\.[0-9]+){1,2})(?:-[0-9]+-g[0-9a-f]+)? `), found: "version-file"},
		},
	},
	{
		// real: res/ls_web_cache_mgr of lsws_whm_plugin.tar.gz of www.litespeedtech.com, whose
		// install.sh copies it with its file VERSION (2.4.10.0) into the theme of cPanel
		name: "litespeed-cpanel-plugin", title: "LiteSpeed user-end cPanel plugin",
		usual: []string{"/usr/local/cpanel/base/frontend/jupiter/ls_web_cache_manager", "/usr/local/cpanel/base/frontend/paper_lantern/ls_web_cache_manager", "/usr/local/cpanel/base/frontend/meridian/ls_web_cache_manager"},
		files: []versionFile{{file: "VERSION", version: regexp.MustCompile(`^([0-9]+(?:\.[0-9]+){1,3})\s*$`), found: "version-file"}},
	},
	{
		// real: conf/buildInfo.xml in ManageEngine_ServiceDesk_Plus_GA.bin of December 2026
		// (<BUILD number="16060"/>). doc: older ones have it in server/default/conf:
		// https://pitstop.manageengine.com/portal/en/kb/articles/how-to-find-your-current-servicedesk-version-running
		// Its conf/product.conf names the product, and the sister products have the same files.
		name: "manageengine-servicedesk-plus", title: "ManageEngine ServiceDesk Plus",
		runs:  regexp.MustCompile(`(?i)/ServiceDesk(?:Plus)?/`),
		usual: []string{"/opt/ManageEngine/ServiceDesk", "/opt/ManageEngine/ServiceDeskPlus"},
		files: []versionFile{
			{file: "conf/buildInfo.xml", version: manageBuildRE, found: "version-file"},
			{file: "server/default/conf/buildInfo.xml", version: manageBuildRE, found: "version-file"},
		},
	},
	// real: conf/product.conf in ManageEngine_PAM360_64bit_GA.bin and _PMP_64bit_GA.bin of
	// December 2026. doc: ADSelfService Plus and its sisters have the same file:
	// https://www.manageengine.com/products/ad-manager/admanager-kb/how-to-check-admanager-plus-current-build-number-architecture.html
	// The directories of the installers on Linux were not seen.
	manageEngine("manageengine-pam360", "ManageEngine PAM360", `PAM ?360`, "PAM360"),
	manageEngine("manageengine-password-manager-pro", "ManageEngine Password Manager Pro", `Pass ?[Ww]ord ?Manager ?Pro`, "PMP"),
	manageEngine("manageengine-adselfservice-plus", "ManageEngine ADSelfService Plus", `ADSelfService ?Plus`, "ADSelfService Plus", "ADSelfServicePlus"),
}

// manageEngine is a program of ManageEngine with its build in conf/product.conf.
func manageEngine(name, title, product string, dirs ...string) programEntry {
	e := programEntry{
		name: name, title: title,
		files: []versionFile{{
			file: "conf/product.conf", of: regexp.MustCompile(`(?m)^product\.name=.*` + product),
			version: regexp.MustCompile(`(?m)^product\.build_number=([0-9]{4,6})\s*$`), found: "configuration",
		}},
	}
	var runs []string
	for _, dir := range dirs {
		e.usual = append(e.usual, "/opt/ManageEngine/"+dir)
		runs = append(runs, "/"+regexp.QuoteMeta(dir)+"/")
	}
	e.runs = regexp.MustCompile("(?i)" + strings.Join(runs, "|"))
	return e
}

// scriptNameRE are the init scripts that are read: those that an installer of one of the
// programs puts there under a name of its own.
var scriptNameRE = regexp.MustCompile(`(?i)confluence|teamcity|papercut|pc-app-server|simplehelp|tomcat|webmin|jenkins|elasticsearch|kibana|ofbiz|servicedesk|pam360|pmp|adselfservice`)
