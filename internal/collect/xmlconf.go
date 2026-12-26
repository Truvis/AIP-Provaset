package collect

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"

	"provaset/internal/model"
)

// Limits on one XML document.
const (
	maxXMLDepth    = 64
	maxXMLElements = 200000
	maxXMLText     = 64 << 10
)

// xmlNode is one element. Its number is its place in the document.
type xmlNode struct {
	name   string
	number int
	attrs  []xml.Attr
	text   strings.Builder
	leaf   bool // no element inside
	parent *xmlNode
	params map[string]string // text of the simple elements right inside
}

// place returns the names of the elements around an element and its own,
// joined by "/", and their numbers. It is worked out for the elements that are
// returned and not kept for each: the names can be as long as the file.
func (n *xmlNode) place() (path string, blocks []int) {
	var names []string
	for e := n; e != nil; e = e.parent {
		names = append(names, printable(e.name, maxContextLen))
		blocks = append(blocks, e.number)
	}
	slices.Reverse(names)
	slices.Reverse(blocks)
	return strings.Join(names, "/"), blocks
}

func (n *xmlNode) attr(name string, fold bool) (string, bool) {
	for _, a := range n.attrs {
		if a.Name.Local == name || fold && strings.EqualFold(a.Name.Local, name) {
			return a.Value, true
		}
	}
	return "", false
}

// parseXML reads a document. The decoder of the standard library knows no
// external entities and expands no entity that a document defines: a
// reference to one is an error, and the fact is then unknown.
func parseXML(text string) ([]*xmlNode, error) {
	d := xml.NewDecoder(strings.NewReader(text))
	d.CharsetReader = func(charset string, input io.Reader) (io.Reader, error) {
		switch strings.ToLower(charset) {
		case "utf-8", "us-ascii":
			return input, nil
		case "iso-8859-1", "latin1":
			data, err := io.ReadAll(input)
			if err != nil {
				return nil, err
			}
			out := make([]byte, 0, len(data))
			for _, b := range data {
				out = utf8.AppendRune(out, rune(b))
			}
			return bytes.NewReader(out), nil
		}
		return nil, fmt.Errorf("the character set %s is not supported", printable(charset, 40))
	}
	var nodes []*xmlNode
	var stack []*xmlNode
	for {
		token, err := d.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("the file is not valid XML, or uses an entity of its own: %w", errConfSyntax)
		}
		switch t := token.(type) {
		case xml.StartElement:
			if len(stack) >= maxXMLDepth || len(nodes) >= maxXMLElements {
				return nil, fmt.Errorf("the XML document is too large: %w", errConfSyntax)
			}
			n := &xmlNode{name: t.Name.Local, number: len(nodes) + 1, attrs: t.Attr, leaf: true}
			if len(stack) > 0 {
				n.parent = stack[len(stack)-1]
				n.parent.leaf = false
			}
			nodes = append(nodes, n)
			stack = append(stack, n)
		case xml.EndElement:
			stack = stack[:len(stack)-1]
		case xml.CharData:
			if len(stack) > 0 {
				if n := stack[len(stack)-1]; n.text.Len()+len(t) <= maxXMLText {
					n.text.Write(t)
				}
			}
		}
	}
	if len(nodes) == 0 {
		return nil, fmt.Errorf("the file holds no XML element: %w", errConfSyntax)
	}
	return nodes, nil
}

// placeOf returns a setting that belongs to an element.
func placeOf(n *xmlNode, value string) model.Setting {
	path, blocks := n.place()
	return model.Setting{Value: value, Args: []string{value}, Context: path, Block: n.number, Blocks: blocks}
}

// answerXML finds the places of every key.
//
//	Element@attribute   the attribute of every element that has it. The block
//	                    is the element.
//	element             the text of every element without elements inside. The
//	                    block is the element around it, so that the parts of
//	                    one servlet share a block.
//	init-param:name     the value of the parameter with that name. The block is
//	                    the servlet or filter it belongs to.
//	property:name       the value of the property with that name. The block is
//	                    the bean it belongs to.
//
// placeholder matches a value that is filled in when the program starts.
func answerXML(nodes []*xmlNode, keys []string, fold bool, placeholder *regexp.Regexp) *confAnswer {
	out := newConfAnswer()
	same := func(a, b string) bool { return a == b || fold && strings.EqualFold(a, b) }
	for _, key := range keys {
		add := func(n *xmlNode, value string) {
			if len(out.places[key]) > maxSettingPlaces {
				return // more than a request may return, see cleanPlaces
			}
			if placeholder != nil && placeholder.MatchString(value) {
				out.setUnknown(key, "its value is filled in when the program starts")
				return
			}
			out.add(key, placeOf(n, value))
		}
		if name, ok := strings.CutPrefix(key, "init-param:"); ok {
			for _, n := range nodes {
				if n.name == "init-param" && n.parent != nil && n.params["param-name"] == name {
					if value, has := n.params["param-value"]; has {
						add(n.parent, value)
					} else {
						out.setUnknown(key, "the parameter has no value")
					}
				}
			}
			continue
		}
		if name, ok := strings.CutPrefix(key, "property:"); ok {
			for _, n := range nodes {
				if has, _ := n.attr("name", false); n.name != "property" || has != name || n.parent == nil {
					continue
				}
				value, simple := n.attr("value", false)
				if !simple {
					value, simple = n.params["value"]
				}
				if !simple {
					out.setUnknown(key, "the property is an object or a list")
					continue
				}
				add(n.parent, value)
			}
			continue
		}
		element, attribute, isAttr := strings.Cut(key, "@")
		for _, n := range nodes {
			if !same(n.name, element) {
				continue
			}
			if isAttr {
				if value, has := n.attr(attribute, fold); has {
					add(n, value)
				}
			} else if n.leaf && n.parent != nil {
				add(n.parent, strings.TrimSpace(n.text.String()))
			}
		}
	}
	return out
}

// pairUp gives every element the text of the simple elements right inside it.
func pairUp(nodes []*xmlNode) {
	for _, n := range nodes {
		if n.leaf && n.parent != nil {
			if n.parent.params == nil {
				n.parent.params = map[string]string{}
			}
			if _, twice := n.parent.params[n.name]; !twice {
				n.parent.params[n.name] = strings.TrimSpace(n.text.String())
			}
		}
	}
}

func (c *collector) readXML(ctx context.Context, path string) ([]*xmlNode, error) {
	data, err := c.readCounted(ctx, path, DefaultMaxFileBytes)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	nodes, err := parseXML(string(data))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	pairUp(nodes)
	return nodes, nil
}

// --- Tomcat ------------------------------------------------------------------

var tomcatProgram = program{names: []string{"java", "jsvc"}, known: []string{"tomcat"}}

// placeholderRE matches ${name}, which Tomcat and ActiveMQ replace by a system
// property.
var placeholderRE = regexp.MustCompile(`\$\{[^}]*\}|%\{[^}]*\}`)

// readTomcatXML reads server.xml, context.xml or web.xml of a Tomcat. The file
// must be in the configuration directory of every Tomcat that runs: a second
// one with a directory of its own can have what this one does not.
func readTomcatXML(ctx context.Context, c *collector, path string, keys []string) (*confAnswer, error) {
	launches, err := c.launches(ctx, tomcatProgram)
	if err != nil {
		return nil, err
	}
	// The files of an application belong to it, whatever Tomcat serves it.
	ofApplication := strings.Contains(path, "/WEB-INF/") || strings.Contains(path, "/META-INF/")
	base := path[:strings.LastIndexByte(path, '/')]
	for _, l := range launches {
		dir := javaProperty(l.argv, "catalina.base")
		if dir == "" || ofApplication || c.sameFile(ctx, dir+"/conf", base) || c.sameFile(ctx, dir, base) {
			continue
		}
		return nil, fmt.Errorf("a running Tomcat reads its configuration from %s/conf: %w", printable(dir, 100), errConfSyntax)
	}
	nodes, err := c.readXML(ctx, path)
	if err != nil {
		return nil, err
	}
	out := answerXML(nodes, keys, false, placeholderRE)
	for key, places := range out.places {
		for _, p := range places {
			// Only "true" is on for Tomcat. It takes "yes" for off, where
			// an expression would take it for on.
			if tomcatOddOn[strings.ToLower(strings.TrimSpace(p.Value))] {
				out.setUnknown(key, "Tomcat does not read its value as an expression would")
			}
		}
	}
	return out, nil
}

var tomcatOddOn = wordSet("yes", "on", "y", "t", "1", "enable", "enabled")

// javaProperty returns the value of -Dname=value on a command line.
func javaProperty(argv []string, name string) string {
	value := ""
	for _, a := range argv {
		if v, ok := strings.CutPrefix(a, "-D"+name+"="); ok {
			value = v // the last one counts
		}
	}
	return value
}

// tomcatHomes are the directories where a Tomcat is looked for. The place that
// tells the version is lib/catalina.jar.
var tomcatHomes = []string{
	"/usr/share/tomcat*", "/usr/local/tomcat*", "/opt/tomcat*", "/opt/apache-tomcat*", "/usr/local/apache-tomcat*", "/srv/tomcat*",
}

// Limits on catalina.jar, which has about 2 MB and 1,500 entries. The list of
// entries is built before any of them is looked at.
const (
	maxCatalinaJar     = 8 << 20
	maxCatalinaEntries = 50000
)

const serverInfoFile = "org/apache/catalina/util/ServerInfo.properties"

var serverNumberRE = regexp.MustCompile(`(?m)^server\.number=([0-9]+\.[0-9]+\.[0-9]+)(?:\.[0-9]+)?(-M[0-9]+|-RC[0-9]+)?\s*$`)

// collectTomcat fills facts.Product["tomcat"] from lib/catalina.jar of the
// installation, live and offline alike. No command runs. A Tomcat that runs
// from another directory is found by its command line.
//
// Two installations with different versions have no one version, and the fact
// is unknown.
func (c *collector) collectTomcat(ctx context.Context) error {
	unknownPath := model.UnknownProduct(model.ProductTomcat)
	homes := map[string]bool{}
	for _, pattern := range tomcatHomes {
		found, err := c.glob(ctx, pattern)
		if err != nil {
			c.unknown(unknownPath, why(err))
			return nil
		}
		for _, dir := range found {
			homes[dir] = true
		}
	}
	launches, err := c.launches(ctx, tomcatProgram)
	if err != nil {
		c.unknown(unknownPath, why(err))
		return nil
	}
	for _, l := range launches {
		if dir := javaProperty(l.argv, "catalina.home"); strings.HasPrefix(dir, "/") {
			homes[cleanAbs(dir)] = true
		}
	}
	versions := map[string]string{} // version -> directory
	for _, dir := range sortedKeys(homes) {
		jar := dir + "/lib/catalina.jar"
		version, err := c.catalinaVersion(ctx, jar)
		if isNotExist(err) {
			continue
		}
		if err != nil {
			c.unknown(unknownPath, reasonAt(jar, err))
			return nil
		}
		versions[version] = dir
	}
	if len(versions) > 1 {
		var parts []string
		for _, v := range sortedKeys(versions) {
			parts = append(parts, v+" in "+versions[v])
		}
		c.unknown(unknownPath, "there are several versions: "+strings.Join(parts, ", "))
		return nil
	}
	if c.facts.Product == nil {
		c.facts.Product = map[string]model.ProductFact{}
	}
	for version := range versions {
		c.facts.Product[model.ProductTomcat] = model.ProductFact{Version: version}
	}
	return nil
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// catalinaVersion reads the version out of catalina.jar, in memory.
func (c *collector) catalinaVersion(ctx context.Context, jar string) (string, error) {
	data, err := c.readFile(ctx, jar, maxCatalinaJar)
	if err != nil {
		return "", err
	}
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return "", errors.New("not a jar file")
	}
	if len(z.File) > maxCatalinaEntries {
		return "", fmt.Errorf("the jar file has more than %d entries", maxCatalinaEntries)
	}
	for _, f := range z.File {
		if f.Name == serverInfoFile {
			return serverNumber(f) // the first entry with a name is the one Java finds
		}
	}
	return "", errors.New("the jar file does not tell a version")
}

func serverNumber(f *zip.File) (string, error) {
	r, err := f.Open()
	if err != nil {
		return "", errors.New("the jar file is damaged")
	}
	defer r.Close()
	text, err := io.ReadAll(io.LimitReader(r, 64<<10))
	if err != nil {
		return "", errors.New("the jar file is damaged")
	}
	if m := serverNumberRE.FindStringSubmatch(string(text)); m != nil {
		return m[1] + m[2], nil
	}
	return "", errors.New("the jar file does not tell a version")
}

// --- ImageMagick -------------------------------------------------------------

// readMagickPolicy reads policy.xml of ImageMagick. Names of elements and
// attributes do not depend on case. The order of the policies matters to
// ImageMagick, and the settings keep it.
func readMagickPolicy(ctx context.Context, c *collector, path string, keys []string) (*confAnswer, error) {
	text, err := c.readText(ctx, path)
	if err != nil {
		return nil, err
	}
	nodes, err := parseXML(plainMagickXML(text))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if !strings.EqualFold(nodes[0].name, "policymap") {
		return nil, fmt.Errorf("%s is not a policy file of ImageMagick: %w", path, errConfSyntax)
	}
	for _, n := range nodes {
		if strings.EqualFold(n.name, "include") {
			return nil, fmt.Errorf("%s includes another policy file: %w", path, errConfSyntax)
		}
	}
	out := answerXML(nodes, keys, true, nil)
	// A policy can hold a password: the one that protects a distributed cache
	// is the value of the policy with the name shared-secret.
	secret := map[int]bool{}
	for _, n := range nodes {
		if name, _ := n.attr("name", true); namesSecret(name) {
			secret[n.number] = true
		}
	}
	for key, places := range out.places {
		if _, attribute, _ := strings.Cut(strings.ToLower(key), "@"); attribute != "value" && attribute != "pattern" {
			continue
		}
		for i := range places {
			places[i].Redacted = places[i].Redacted || secret[places[i].Block]
		}
	}
	return out, nil
}

// plainMagickXML removes what ImageMagick skips: comments, up to the first
// "->", and the document type, up to "]>". Its own files have comments that
// XML does not allow.
func plainMagickXML(text string) string {
	var b strings.Builder
	for {
		start := strings.Index(text, "<!")
		if start < 0 {
			break
		}
		b.WriteString(text[:start])
		text = text[start:]
		end := "]>"
		if strings.HasPrefix(text, "<!--") {
			end = "->"
		}
		i := strings.Index(text[2:], end)
		if i < 0 {
			return b.String() // the rest is a comment
		}
		text = text[2+i+len(end):]
	}
	return b.String() + text
}

// --- ActiveMQ ----------------------------------------------------------------

// readActiveMQ reads activemq.xml or jetty.xml.
func readActiveMQ(ctx context.Context, c *collector, path string, keys []string) (*confAnswer, error) {
	nodes, err := c.readXML(ctx, path)
	if err != nil {
		return nil, err
	}
	return answerXML(nodes, keys, false, placeholderRE), nil
}
