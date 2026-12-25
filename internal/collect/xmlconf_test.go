package collect

import (
	"archive/zip"
	"bytes"
	"fmt"
	"sort"
	"strings"
	"testing"

	"provaset/internal/model"
)

const (
	serverXML = "/etc/tomcat10/server.xml"
	webXML    = "/etc/tomcat10/web.xml"
)

// What Tomcat 10.1 does with the same files: the connectors it starts, and the
// answer to a PUT request (201 when the default servlet writes, 405 when not).
func TestTomcatOracle(t *testing.T) {
	var cases []struct {
		Server, Web string
		Handlers    []string
		Put         int
	}
	readOracle(t, "tomcat.json", &cases)
	unknown := 0
	for i, c := range cases {
		facts := collectOK(t, openTree(t, writeTree(t, baseSystem(map[string]string{serverXML: c.Server, webXML: c.Web}))),
			confReq(model.FactXMLConf, serverXML, model.XMLTomcatServer, "Connector@port", "Connector@protocol", "Connector@secret", "Connector@secretRequired", "UpgradeProtocol@className"),
			confReq(model.FactXMLConf, webXML, model.XMLTomcatWeb, "init-param:readonly", "servlet-name", "url-pattern", "servlet-class"))
		server, known := facts.XMLConf[serverXML]
		_, portKnown := server["Connector@port"]
		_, protocolKnown := server["Connector@protocol"]
		if !known || !portKnown || !protocolKnown {
			unknown++ // an entity, a file cut off, a port from a property
			continue
		}
		byBlock := func(key string, block int) (string, bool) {
			for _, s := range server[key] {
				if s.Block == block {
					return s.Value, true
				}
			}
			return "", false
		}
		var got []string
		for _, p := range server["Connector@port"] {
			protocol, _ := byBlock("Connector@protocol", p.Block)
			kind := "http-nio"
			if strings.HasPrefix(protocol, "AJP") || strings.Contains(protocol, ".ajp.") {
				kind = "ajp-nio"
				if _, secret := byBlock("Connector@secret", p.Block); !secret {
					if v, _ := byBlock("Connector@secretRequired", p.Block); v != "false" {
						continue // Tomcat does not start it
					}
				}
			}
			got = append(got, kind+"-127.0.0.1-"+p.Value)
		}
		sort.Strings(got)
		want := sortedCopy(c.Handlers)
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("case %d: got %v, Tomcat starts %v\n%s", i, got, want, c.Server)
		}
		if c.Web == "" {
			continue
		}
		web := facts.XMLConf[webXML]
		readonly, asked := web["init-param:readonly"]
		if !asked {
			unknown++
			continue
		}
		writes := false
		for _, p := range readonly {
			for _, name := range web["servlet-name"] {
				if name.Block == p.Block && name.Value == "default" && strings.EqualFold(strings.TrimSpace(p.Value), "false") {
					writes = true
				}
			}
			if strings.EqualFold(p.Value, "no") {
				writes = true // off for an expression, and for Tomcat
			}
		}
		if writes != (c.Put == 201) {
			t.Errorf("case %d: the facts say writes=%v, PUT answered %d\n%s", i, writes, c.Put, c.Web)
		}
	}
	// An entity, a cut file, a port from a property, and two switches that
	// Tomcat reads as off and an expression would read as on: yes and 1.
	if unknown != 5 {
		t.Errorf("%d cases are unknown", unknown)
	}
}

func TestMagickPolicyOracle(t *testing.T) {
	var cases []struct {
		Policy string
		List   []map[string]string
	}
	readOracle(t, "imagemagick.json", &cases)
	const path = "/etc/ImageMagick-6/policy.xml"
	compared := 0
	for i, c := range cases {
		facts := collectOK(t, openTree(t, writeTree(t, baseSystem(map[string]string{path: c.Policy}))),
			confReq(model.FactXMLConf, path, model.XMLImageMagick, "policy@domain", "policy@rights", "policy@pattern"))
		s, known := facts.XMLConf[path]
		if !known {
			if !strings.Contains(c.Policy, "NOROOT") {
				t.Errorf("case %d: %v", i, facts.Unknown)
			}
			continue
		}
		render := func(domain, rights, pattern string) string {
			return strings.ToLower(domain + "/" + strings.NewReplacer("|", " ", "  ", " ").Replace(rights) + "/" + pattern)
		}
		var got, want []string
		for _, d := range s["policy@domain"] {
			line := map[string]string{}
			for _, key := range []string{"policy@rights", "policy@pattern"} {
				for _, p := range s[key] {
					if p.Block == d.Block {
						line[key] = p.Value
					}
				}
			}
			got = append(got, render(d.Value, line["policy@rights"], line["policy@pattern"]))
		}
		for _, p := range c.List {
			want = append(want, render(p["domain"], p["rights"], p["pattern"]))
		}
		sort.Strings(got)
		sort.Strings(want)
		if compared += len(got); fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("case %d: got %v\nImageMagick has %v", i, got, want)
		}
	}
	if compared < 20 {
		t.Errorf("only %d policies compared", compared)
	}
}

func TestActiveMQ(t *testing.T) {
	const broker, jetty = "/opt/activemq/conf/activemq.xml", "/opt/activemq/conf/jetty.xml"
	files := baseSystem(map[string]string{
		broker: `<beans xmlns="http://www.springframework.org/schema/beans">
  <broker xmlns="http://activemq.apache.org/schema/core" brokerName="localhost" dataDirectory="${activemq.data}">
    <transportConnectors>
      <transportConnector name="openwire" uri="tcp://admin:` + marker + `@0.0.0.0:61616?maximumConnections=1000"/>
      <!-- <transportConnector name="old" uri="tcp://0.0.0.0:1"/> -->
    </transportConnectors>
  </broker>
  <import resource="jetty.xml"/>
</beans>`,
		jetty: `<beans><bean id="fileserver" class="org.eclipse.jetty.webapp.WebAppContext">
  <property name="contextPath" value="/fileserver"/><property name="resourceBase" value="${activemq.home}/webapps/fileserver"/>
  <property name="password" value="` + marker + `"/><property name="logUrlOnStart"><value>true</value></property><property name="handlers"><list/></property>
</bean><bean id="api" class="x"><property name="contextPath" value="/api"/></bean></beans>`,
	})
	facts := collectOK(t, openTree(t, writeTree(t, files)),
		confReq(model.FactXMLConf, broker, model.XMLActiveMQ, "transportConnector@uri", "broker@brokerName", "import@resource"),
		confReq(model.FactXMLConf, jetty, model.XMLActiveMQ, "property:contextPath", "property:resourceBase", "property:password", "property:logUrlOnStart", "property:handlers", "bean@id"))
	noMarker(t, facts)
	b, j := facts.XMLConf[broker], facts.XMLConf[jetty]
	if got := settingText(b["transportConnector@uri"]); got != "tcp://0.0.0.0:61616?maximumConnections=1000@beans/broker/transportConnectors/transportConnector" {
		t.Errorf("uri: %s", got)
	}
	if got := settingText(j["property:contextPath"]) + ";" + settingText(j["property:password"]) + ";" + settingText(j["property:logUrlOnStart"]); got !=
		"/fileserver@beans/bean | /api@beans/bean;<secret>@beans/bean;true@beans/bean" {
		t.Errorf("properties: %s", got)
	}
	if j["property:contextPath"][0].Block != j["bean@id"][0].Block || j["property:contextPath"][1].Block != j["bean@id"][1].Block {
		t.Errorf("blocks: %+v %+v", j["property:contextPath"], j["bean@id"])
	}
	wantUnknown(t, facts, "xmlconf."+jetty+"#property:resourceBase", "filled in when the program starts")
	wantUnknown(t, facts, "xmlconf."+jetty+"#property:handlers", "object or a list")
}

func TestXMLIsReadWithLimits(t *testing.T) {
	req := confReq(model.FactXMLConf, serverXML, model.XMLTomcatServer, "Connector@port")
	deep := strings.Repeat("<a>", 100) + strings.Repeat("</a>", 100)
	for name, text := range map[string]string{
		"an external entity": `<!DOCTYPE Server [<!ENTITY x SYSTEM "file:///etc/passwd">]><Server><Connector port="&x;"/></Server>`,
		"nested entities":    `<!DOCTYPE a [<!ENTITY a "aa"><!ENTITY b "&a;&a;">]><Server><Connector port="&b;"/></Server>`,
		"too deep":           deep, "cut off": "<Server><Connector port=\"1\"/>", "empty": "", "text": "port=1",
		"another character set": `<?xml version="1.0" encoding="UTF-16"?><Server/>`, "not a name": "<1/>",
	} {
		facts := collectOK(t, openTree(t, writeTree(t, baseSystem(map[string]string{serverXML: text}))), req)
		if reasonOf(facts, "xmlconf."+serverXML) == "" {
			t.Errorf("%s: %+v", name, facts.XMLConf)
		}
	}
	latin := "<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><Server><!-- caf\xe9 --><Connector port=\"8080\"/></Server>"
	facts := collectOK(t, openTree(t, writeTree(t, baseSystem(map[string]string{serverXML: latin}))), req)
	if got := settingText(facts.XMLConf[serverXML]["Connector@port"]); got != "8080@Server/Connector" {
		t.Errorf("Latin 1: %q %v", got, facts.Unknown)
	}
	facts = collectOK(t, openTree(t, writeTree(t, baseSystem(nil))), req)
	wantUnknown(t, facts, "xmlconf."+serverXML, "does not exist")
}

// A Tomcat that runs from another directory does not read this file.
func TestTomcatRunsElsewhere(t *testing.T) {
	files := baseSystem(map[string]string{serverXML: "<Server><Connector port=\"8080\"/></Server>", "/var/lib/tomcat10/conf": "-> /etc/tomcat10"})
	req := confReq(model.FactXMLConf, serverXML, model.XMLTomcatServer, "Connector@port")
	run := func(bases ...string) *model.Facts {
		ps := "    1 systemd\n"
		tr := liveTree(t, writeTree(t, files), nil)
		for i, base := range bases {
			ps += fmt.Sprintf("   %d java\n", 10+i)
			tr.overlay[fmt.Sprintf("/proc/%d/cmdline", 10+i)] = "/usr/bin/java\x00-Dcatalina.base=" + base + "\x00-Dcatalina.home=/usr/share/tomcat10\x00org.apache.catalina.startup.Bootstrap\x00start\x00"
		}
		tr.cmds["ps -e -o pid=,comm="] = fakeCmd{stdout: ps}
		return collectOK(t, tr, req)
	}
	wantKnown(t, run(), "xmlconf."+serverXML)
	wantKnown(t, run("/var/lib/tomcat10"), "xmlconf."+serverXML)
	wantUnknown(t, run("/srv/other"), "xmlconf."+serverXML, "/srv/other/conf")
	// A second Tomcat can have the connector that this file does not have.
	wantUnknown(t, run("/srv/other", "/var/lib/tomcat10"), "xmlconf."+serverXML, "/srv/other/conf")
	wantUnknown(t, run("/var/lib/tomcat10", "/srv/other"), "xmlconf."+serverXML, "/srv/other/conf")
}

func catalinaJar(t *testing.T, number string) string {
	t.Helper()
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for name, text := range map[string]string{"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\n",
		serverInfoFile: "# comment\nserver.info=Apache Tomcat/" + number + " (Debian)\nserver.number=" + number + "\nserver.built=Jun 2 2026 12:45:43 UTC\n"} {
		w, err := z.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(text)); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestTomcatVersion(t *testing.T) {
	jar := catalinaJar(t, "10.1.55.0")
	cases := []struct {
		name    string
		files   map[string]string
		version string // "" for not installed
		reason  string // of an unknown version
	}{
		{"Debian", map[string]string{"/usr/share/java/tomcat10-catalina.jar": jar, "/usr/share/tomcat10/lib/catalina.jar": "-> ../../java/tomcat10-catalina.jar", "/usr/share/tomcat10-admin/x": ""}, "10.1.55", ""},
		{"Rocky", map[string]string{"/usr/share/java/tomcat/catalina.jar": jar, "/usr/share/tomcat/lib": "-> /usr/share/java/tomcat"}, "10.1.55", ""},
		{"archive", map[string]string{"/opt/apache-tomcat-9.0.98/lib/catalina.jar": catalinaJar(t, "9.0.98.0")}, "9.0.98", ""},
		{"milestone", map[string]string{"/opt/tomcat/lib/catalina.jar": catalinaJar(t, "11.0.0.0-M4")}, "11.0.0-M4", ""},
		{"none", nil, "", ""},
		{"two alike", map[string]string{"/opt/tomcat/lib/catalina.jar": jar, "/opt/tomcat-b/lib/catalina.jar": jar}, "10.1.55", ""},
		{"two versions", map[string]string{"/opt/tomcat/lib/catalina.jar": jar, "/usr/local/tomcat/lib/catalina.jar": catalinaJar(t, "9.0.98.0")}, "", "several versions"},
		{"damaged", map[string]string{"/opt/tomcat/lib/catalina.jar": "PK"}, "", "not a jar"},
		{"no version", map[string]string{"/opt/tomcat/lib/catalina.jar": catalinaJar(t, "x")}, "", "does not tell"},
	}
	for _, c := range cases {
		facts := collectOK(t, openTree(t, writeTree(t, baseSystem(c.files))), productReq(model.ProductTomcat))
		if c.reason != "" {
			wantUnknown(t, facts, "product.tomcat", c.reason)
			continue
		}
		wantKnown(t, facts, "product.tomcat")
		if got := facts.Product["tomcat"].Version; got != c.version {
			t.Errorf("%s: version %q, want %q", c.name, got, c.version)
		}
	}
	// One that runs from a place of its own is found by its command line.
	tr := liveTree(t, writeTree(t, baseSystem(map[string]string{"/srv/app/lib/catalina.jar": jar})), map[string]fakeCmd{"ps -e -o pid=,comm=": {stdout: " 1 init\n 9 java\n"}})
	tr.overlay["/proc/9/cmdline"] = "java\x00-Dcatalina.home=/srv/app\x00"
	if facts := collectOK(t, tr, productReq(model.ProductTomcat)); facts.Product["tomcat"].Version != "10.1.55" {
		t.Errorf("running: %v %v", facts.Product, facts.Unknown)
	}
	for _, call := range tr.calls {
		if !strings.HasPrefix(call, "ps ") {
			t.Errorf("a command was run: %s", call)
		}
	}
}
