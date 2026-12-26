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

// java6RE is the version in the manifest of a jar of Java up to 8, with its update.
var java6RE = regexp.MustCompile(`(?m)^Implementation-Version: (1\.[4-8]\.[0-9][_-][0-9]{1,3})\s*$`)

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
		return "" // Zulu 7 update 352 says "1.7.0" here: nobody knows which update it is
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
		// in PaperCut. The one of azul/zulu-openjdk:7 (update 352) says only "1.7.0", and Java 6
		// has no such file (zulu6.22.0.3-jdk6.0.119 of cdn.azul.com). There the manifest of
		// jce.jar has the update: "1.7.0_352" and "1.6.0-119". Whether that of Oracle names it
		// was not seen.
		// doc: https://openjdk.org/jeps/223 for the forms "1.8.0_74" and "9.0.4"
		name: "java", title: "Java",
		runs: regexp.MustCompile(`^(?:/\S*/)?java(?:\s|$)`), file: true,
		// Oracle, Azul, Adoptium and others give out packages. doc: the names of Oracle's stand in
		// https://docs.oracle.com/en/java/javase/17/install/installation-jdk-linux-platforms.html,
		// those of the others were not checked one by one.
		shipped: regexp.MustCompile(`^(?:jdk|jre)(?:-?[0-9][0-9._]*)?(?:-headful|-headless)?$|^oracle-java|^zulu[0-9-]|^(?:temurin|adoptopenjdk|bellsoft-java|msopenjdk)-|^bellsoft-java|^semeru-|^sapmachine-`),
		usual:   []string{"/usr/java/*", "/usr/lib/jvm/*", "/opt/java/*", "/opt/jdk*", "/opt/jre*", "/usr/local/jdk*", "/usr/local/jre*", "/usr/local/java*"},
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
			{name: exactly("zimbra-patch"), alone: true, version: regexp.MustCompile(`^([0-9]{1,2}\.[0-9]\.[0-9]{1,2})\.[0-9]{9,11}(?:\.(p[0-9]{1,3}))?-`), form: zimbraForm},
			{name: exactly("zimbra-core"), alone: true, version: regexp.MustCompile(`^([0-9]{1,2}\.[0-9]\.[0-9]{1,2})\.GA`)},
		},
	},
	{
		// doc: https://docs.gitlab.com/update/package/ ("gitlab-ee=16.2.3-ee.0")
		name: "gitlab", title: "GitLab",
		packages: []makerPackage{{name: exactly("gitlab-ee", "gitlab-ce"), alone: true, version: regexp.MustCompile(`^([0-9]+\.[0-9]+\.[0-9]+)-(?:ee|ce)\.[0-9]+`)}},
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
		packages: []makerPackage{{name: exactly("plexmediaserver"), alone: true, version: regexp.MustCompile(`^([0-9]+(?:\.[0-9]+){3})-[0-9a-f]{7,}`)}},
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
		packages: []makerPackage{{name: exactly("ibm-aspera-faspex", "aspera-faspex"), alone: true, version: regexp.MustCompile(`^([0-9]\.[0-9]\.[0-9]{1,2})(?:[.-]|$)`)}},
	},
	{
		// real: RELEASE-NOTES beside lib/catalina.jar in the image tomcat:9.0.80
		// doc: https://tomcat.apache.org/tomcat-9.0-doc/RUNNING.txt
		name: "tomcat", title: "Apache Tomcat", part: true,
		runs:  regexp.MustCompile(`org\.apache\.catalina\.startup\.Bootstrap|\bcatalina\.(?:sh|home)`),
		usual: tomcatDirs,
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
			// Drupal 8 and later have a core/includes/bootstrap.inc without this line.
			{file: "includes/bootstrap.inc", of: regexp.MustCompile(`(?m)^define\('VERSION', '`), version: regexp.MustCompile(`(?m)^define\('VERSION', '([0-9]+\.[0-9]+)'\);`), found: "version-file"},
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

	// --- more web applications ---
	{
		// real: joomla:4.2.7
		name: "joomla", title: "Joomla!", web: true,
		files: []versionFile{{file: "administrator/manifests/files/joomla.xml", version: manifestVersionRE, found: "manifest"}},
	},
	// doc: https://docs.joomla.org/Manifest_files: the manifest of a component lies in
	// administrator/components/com_<name>/<name>.xml. The packages of these five were not seen.
	joomlaExtension("joomla-jce", "JCE editor for Joomla", "jce"),
	joomlaExtension("joomla-sp-page-builder", "SP Page Builder for Joomla", "sppagebuilder"),
	joomlaExtension("joomla-icagenda", "iCagenda for Joomla", "icagenda"),
	joomlaExtension("joomla-page-builder-ck", "Page Builder CK for Joomla", "pagebuilderck"),
	joomlaExtension("joomla-balbooa-forms", "Balbooa Forms for Joomla", "baforms"),
	{
		// real: $wp_version in wp-includes/version.php of 4.9.8, 6.4.2 and 7.1.4:
		// https://github.com/WordPress/WordPress/blob/6.4.2/wp-includes/version.php
		name: "wordpress", title: "WordPress", web: true,
		files: []versionFile{{file: "wp-includes/version.php", version: regexp.MustCompile(`(?m)^\$wp_version = '([0-9]{1,2}\.[0-9]{1,2}(?:\.[0-9]{1,3})?)';`), found: "version-file"}},
	},
	// real: the main files of social-warfare 3.5.2, duplicator 1.3.26 and wp-file-manager
	// 8.0.7 on plugins.svn.wordpress.org. A plugin that is switched off counts: its files
	// can still be called.
	wordpressPlugin("wordpress-social-warfare", "Social Warfare for WordPress", "social-warfare/social-warfare.php"),
	wordpressPlugin("wordpress-duplicator", "Duplicator for WordPress", "duplicator/duplicator.php"),
	wordpressPlugin("wordpress-file-manager", "File Manager for WordPress", "wp-file-manager/file_folder_manager.php"),
	{
		// real: program/include/iniset.php of the releases 1.4.3 and 1.6.9
		name: "roundcube", title: "Roundcube Webmail", web: true, usual: []string{"/opt/roundcube*", "/var/www/roundcube*"},
		files: []versionFile{{file: "program/include/iniset.php", version: regexp.MustCompile(`(?m)^define\('RCMAIL_VERSION', '([0-9]+\.[0-9]+\.[0-9]+)'\);`), found: "version-file"}},
	},
	{
		// real: inc/define.php of GLPI 9.5.7 and 10.0.2. Since 10.0.7 it is in src/autoload/constants.php
		// or inc/define.php again: a release without the line is unknown.
		name: "glpi", title: "GLPI", web: true, usual: []string{"/usr/share/glpi"},
		files: []versionFile{
			{file: "inc/define.php", version: glpiRE, found: "version-file"},
			{file: "src/autoload/constants.php", version: glpiRE, found: "version-file"},
		},
	},
	{
		// real: version.php of ownCloud 10.13.0. Nextcloud 28 has the same file with another vendor.
		name: "owncloud", title: "ownCloud", web: true,
		files: []versionFile{{file: "version.php", of: regexp.MustCompile(`(?m)^\$vendor = 'owncloud';`), version: regexp.MustCompile(`(?m)^\$OC_VersionString = '([0-9]+\.[0-9]+\.[0-9]+)`), found: "version-file"}},
	},
	{
		// doc: https://doc.owncloud.com/server/next/developer_manual/app/fundamentals/info.html for appinfo/info.xml.
		// The app itself was not seen.
		name: "owncloud-graphapi", title: "Graph API app of ownCloud", web: true,
		files: []versionFile{
			{file: "apps/graphapi/appinfo/info.xml", version: manifestVersionRE, found: "manifest"},
			{file: "apps-external/graphapi/appinfo/info.xml", version: manifestVersionRE, found: "manifest"},
		},
	},
	{
		// real: appinfo/info.xml in the source of the app, https://github.com/CollaboraOnline/richdocumentscode
		name: "collabora-code-server", title: "Collabora Online Built-in CODE Server for Nextcloud", web: true,
		files: []versionFile{
			{file: "apps/richdocumentscode/appinfo/info.xml", version: manifestVersionRE, found: "manifest"},
			{file: "custom_apps/richdocumentscode/appinfo/info.xml", version: manifestVersionRE, found: "manifest"},
		},
	},
	{
		// real: the release 1.4.7 at https://github.com/daylightstudio/FUEL-CMS
		name: "fuel-cms", title: "FUEL CMS", web: true,
		files: []versionFile{{file: "fuel/modules/fuel/config/fuel_constants.php", version: regexp.MustCompile(`(?m)^define\('FUEL_VERSION', '([0-9]+(?:\.[0-9]+){1,2})'\);`), found: "version-file"}},
	},
	{
		// real: lib/MT.pm of the source at https://github.com/movabletype/movabletype ('9.3.3', behind the
		// name and the code of the product). A released copy was not seen.
		name: "movable-type", title: "Movable Type", web: true, usual: []string{"/var/www/cgi-bin/mt", "/usr/local/www/cgi-bin/mt"},
		files: []versionFile{{file: "lib/MT.pm", version: regexp.MustCompile(`(?s)\$RELEASE_VERSION_ID\s*\)\s*=\s*\(\s*'[^']*',\s*'[^']*',\s*'([0-9]+\.[0-9]+(?:\.[0-9]+)?)'`), found: "version-file"}},
	},
	{
		// real: sugar_version.php of SuiteCRM, which keeps the file of the last free SugarCRM (6.5.25).
		// SuiteCRM has suitecrm_version.php beside it and is another program.
		name: "sugarcrm", title: "SugarCRM", web: true,
		files: []versionFile{{file: "sugar_version.php", of: regexp.MustCompile(`(?m)^\$sugar_flavor\s*=\s*'(?:PRO|ENT|ULT|CORP)'`), version: regexp.MustCompile(`(?m)^\$sugar_version\s*=\s*'([0-9]+\.[0-9]+\.[0-9]+)`), found: "version-file"}},
	},

	// --- applications of Java ---
	{
		// real: sonatype/nexus3:3.21.1. Its parts lie in directories with the version as their name.
		// Since 3.78 there is one archive instead, and that form was not seen.
		name: "nexus-repository", title: "Sonatype Nexus Repository",
		runs:  regexp.MustCompile(`org\.sonatype\.nexus\.`),
		usual: []string{"/opt/sonatype/nexus", "/opt/nexus*"},
		mark:  "system/org/sonatype/nexus/assemblies/nexus-base-feature",
		files: []versionFile{{file: "system/org/sonatype/nexus/assemblies/nexus-base-feature/[0-9]*", inName: true, ofSub: true, version: regexp.MustCompile(`^([0-9]+\.[0-9]+\.[0-9]+)-[0-9]{2}$`), found: "file-name"}},
	},
	{
		// real: nextgenhealthcare/connect:4.4.0. Every extension that comes with it names its version.
		name: "mirth-connect", title: "NextGen Mirth Connect",
		runs:  regexp.MustCompile(`mirth-server-launcher\.jar|com\.mirth\.connect\.`),
		usual: []string{"/opt/connect"},
		files: []versionFile{{file: "extensions/http/destination.xml", version: regexp.MustCompile(`<mirthVersion>([0-9]+\.[0-9]+\.[0-9]+)</mirthVersion>`), found: "manifest"}},
	},
	{
		// real: dotcms/dotcms:22.01
		name: "dotcms", title: "dotCMS",
		inside: tomcatRE, usual: append(tomcatDirs, "/var/lib/tomcat*"), mark: "webapps/ROOT/WEB-INF/felix",
		files: []versionFile{{file: "webapps/ROOT/WEB-INF/lib/dotcms_[0-9]*.jar", inName: true, version: regexp.MustCompile(`^dotcms_([0-9]{1,2}\.[0-9]{1,2}(?:\.[0-9]{1,2}){0,2})_`), found: "file-name"}},
	},
	{
		// real: roller.war in apache-roller-6.1.4-binary.zip of archive.apache.org
		name: "roller", title: "Apache Roller",
		inside: tomcatRE, usual: append(tomcatDirs, "/var/lib/tomcat*"),
		files: []versionFile{
			{file: "webapps/roller/WEB-INF/classes/roller-version.properties", version: rollerRE, found: "version-file"},
			{file: "webapps/ROOT/WEB-INF/classes/roller-version.properties", version: rollerRE, found: "version-file"},
		},
	},
	// real: the directory wso2am-4.0.0 in wso2/wso2am:4.0.0. Only the name of the directory tells the
	// version of the product: bin/wso2carbon-version.txt is about the platform below it.
	wso2("wso2-api-manager", "WSO2 API Manager", "wso2am"),
	wso2("wso2-identity-server", "WSO2 Identity Server", "wso2is"),
	// doc: https://www.jenkins.io/doc/book/managing/plugins/ and https://www.jenkins.io/doc/book/installing/linux/.
	// real: the plugins in a container of jenkins/jenkins:2.440.1-alpine
	jenkinsPlugin("jenkins-script-security", "Script Security Plugin of Jenkins", "script-security"),
	jenkinsPlugin("jenkins-workflow-cps", "Pipeline: Groovy Plugin of Jenkins", "workflow-cps"),

	// --- more packages of makers. real: the form of each version stands in the package list of
	// the maker, read on 2026-12-26 ---
	maker("solarwinds-web-help-desk", "SolarWinds Web Help Desk", `(?i:webhelpdesk)`, `^([0-9]{2,4}\.[0-9]+(?:\.[0-9]+)?)(?:[.-]|$)`),                                                                        // doc: thwack.solarwinds.com names webhelpdesk-12.7.10.172.x86_64.rpm. Not seen
	maker("google-chrome", "Google Chrome", `google-chrome-(?:stable|beta|unstable)`, `^([0-9]+(?:\.[0-9]+){3})-[0-9]$`),                                                                                     // dl.google.com/linux/chrome/deb: 159.0.8154.112-1
	maker("mongodb", "MongoDB Server", `mongodb-(?:org|enterprise)-server`, `^([0-9]+\.[0-9]+\.[0-9]+)(?:-[0-9]\.(?:el|amzn)[0-9]+(?:_[0-9]+)?)?$`),                                                          // repo.mongodb.org: 7.0.50
	maker("wazuh", "Wazuh Server", `wazuh-manager`, `^([0-9]+\.[0-9]+\.[0-9]+)-[0-9]+`),                                                                                                                      // packages.wazuh.com: 4.14.12-1
	maker("couchdb", "Apache CouchDB", `couchdb`, `^([0-9]+(?:\.[0-9]+){2,3})(?:(?:-[0-9])?~[a-z]+|-[0-9]\.el[0-9]+)?$`),                                                                                     // apache.jfrog.io: 3.5.4.2~bookworm. couchdb:3.2.1 has 3.2.1-1~bullseye
	maker("onlyoffice-document-server", "ONLYOFFICE Document Server", `onlyoffice-documentserver(?:-ee|-de)?`, `^([0-9]+\.[0-9]+\.[0-9]+)-[0-9]+`),                                                           // download.onlyoffice.com: 9.4.0-129
	maker("onlyoffice-workspace", "ONLYOFFICE Workspace", `onlyoffice-communityserver`, `^([0-9]+\.[0-9]+\.[0-9]+)[.-][0-9]+`),                                                                               // download.onlyoffice.com: 12.9.1.1989
	maker("omi", "Microsoft Open Management Infrastructure", `omi`, `^([0-9]+\.[0-9]+\.[0-9]+)[.-]([0-9]+)$`),                                                                                                // packages.microsoft.com: 1.9.4.0, as rpm 1.9.4-0
	maker("artifactory", "JFrog Artifactory", `jfrog-artifactory-(?:pro|oss|jcr|cpp-ce)`, `^([0-9]+\.[0-9]+\.[0-9]+)(?:-[0-9]+)?$`),                                                                          // releases.jfrog.io: 7.161.26
	maker("zammad", "Zammad", `zammad`, `^([0-9]+\.[0-9]+\.[0-9]+)-[0-9]{10}\.[0-9a-f]{8}`),                                                                                                                  // dl.packager.io: 7.0.2-1781669454.9dc15acf.bookworm
	maker("zabbix", "Zabbix Server and Frontend", `zabbix-(?:frontend-php|web|server-mysql|server-pgsql)`, `^(?:1:)?([0-9]+\.[0-9]+\.[0-9]+)-(?:[0-9]+\+(?:debian|ubuntu)|release[0-9]+\.(?:el|amzn|sles))`), // repo.zabbix.com: 1:5.4.12-1+ubuntu20.04. The rpm (release1.el9) was not seen
	maker("splunk", "Splunk Enterprise", `splunk`, `^([0-9]+\.[0-9]+\.[0-9]+(?:\.[0-9]+)?)(?:[-+][0-9a-f]+)?$`),                                                                                              // doc: https://docs.splunk.com/Documentation/Splunk/latest/Installation/InstallonLinux names splunk-<version>-<build>. Not seen
	maker("apisix", "Apache APISIX", `apisix`, `^([0-9]+\.[0-9]+\.[0-9]+)(?:-[0-9]+)?(?:\.el[0-9]+|\.ubi[0-9.]+)?$`),                                                                                         // doc: https://apisix.apache.org/docs/apisix/installation-guide/. Not seen
	maker("acronis-backup-cpanel", "Acronis Backup plugin for cPanel & WHM", `acronis-backup-cpanel`, `^([0-9]\.[0-9]+\.[0-9]+)[.-]([0-9]{2,4})`),                                                            // doc: https://www.acronis.com/en/support/documentation/WHMCPanel/uninstalling-plugin.html for the name. The form of 1.9.3 was not seen
}

// manifestVersionRE is the version in a manifest of Joomla, ownCloud or Nextcloud.
var (
	manifestVersionRE = regexp.MustCompile(`<version>([0-9]+(?:\.[0-9]+){1,4})</version>`)
	glpiRE            = regexp.MustCompile(`(?m)^\s*define\(["']GLPI_VERSION["'], ["']([0-9]+\.[0-9]+\.[0-9]+)["']\);`)
)

var (
	// tomcatRE matches the server that can have an application inside.
	tomcatRE   = regexp.MustCompile(`-Dcatalina\.base=`)
	tomcatDirs = []string{"/usr/local/tomcat*", "/opt/tomcat*", "/opt/apache-tomcat*", "/usr/local/apache-tomcat*", "/usr/share/tomcat*"}
	rollerRE   = regexp.MustCompile(`(?m)^ro\.version=([0-9]+\.[0-9]+\.[0-9]+)\s*$`)
)

func wso2(name, title, dir string) programEntry {
	return programEntry{
		name: name, title: title, runs: regexp.MustCompile(`/` + dir + `-[0-9.]+(?:/|\s|$)`), usual: []string{"/opt/" + dir + "-*", "/opt/wso2/" + dir + "-*"},
		mark: "repository/conf/carbon.xml", files: []versionFile{{ofDir: true, version: regexp.MustCompile(`^` + dir + `-([0-9]+\.[0-9]+\.[0-9]+)$`), found: "file-name"}},
	}
}

// jenkinsPlugin is a plugin in the directory of the data. "1433.v17c58a_e45cc1" is version 1433: the
// letters name the commit (https://www.jenkins.io/doc/developer/publishing/releasing-cd/).
func jenkinsPlugin(name, title, plugin string) programEntry {
	return programEntry{name: name, title: title, usual: []string{"/var/lib/jenkins", "/var/jenkins_home"}, files: []versionFile{{
		file: "plugins/" + plugin + "/META-INF/MANIFEST.MF", version: regexp.MustCompile(`(?m)^Plugin-Version: ([0-9]+(?:\.[0-9]+)*)(?:\.v[0-9a-f_]+)?\s*$`), found: "manifest",
	}}}
}

func joomlaExtension(name, title, component string) programEntry {
	return programEntry{name: name, title: title, web: true, files: []versionFile{{
		file: "administrator/components/com_" + component + "/" + component + ".xml", version: manifestVersionRE, found: "manifest",
	}}}
}

// wordpressPlugin is a plugin with its version in the head of its main file:
// https://developer.wordpress.org/plugins/plugin-basics/header-requirements/
func wordpressPlugin(name, title, main string) programEntry {
	return programEntry{name: name, title: title, web: true, files: []versionFile{{
		file: "wp-content/plugins/" + main, version: regexp.MustCompile(`(?mi)^[ \t/*#@]*Version:\s*([0-9]+(?:\.[0-9]+){1,4})\s*$`), found: "version-file",
	}}}
}

// maker is a program that comes as a package of its maker and in no other way that is known here.
func maker(name, title, pkg, version string) programEntry {
	return programEntry{name: name, title: title, packages: []makerPackage{{name: regexp.MustCompile("^(?:" + pkg + ")$"), version: regexp.MustCompile(version), alone: name != "couchdb" && name != "zabbix"}}}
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
