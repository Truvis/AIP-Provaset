package collect

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"

	"provaset/internal/model"
)

// jsonconf and yamlconf: the value at a path of names joined by dots.

// maxTreeDepth bounds the nesting of a document.
const maxTreeDepth = 32

// --- Docker ------------------------------------------------------------------

var dockerProgram = program{names: []string{"dockerd"}, units: []string{"docker.service"}}

// dockerFlag returns the option of dockerd for a key of daemon.json. An option
// that can be given several times has the singular as its name.
func dockerFlag(key string) string {
	switch key {
	case "insecure-registries":
		return "insecure-registry"
	case "authorization-plugins", "hosts", "registry-mirrors", "labels", "storage-opts", "exec-opts", "log-opts",
		"dns-opts", "default-ulimits", "cluster-store-opts", "node-generic-resources", "default-network-opts":
		return strings.TrimSuffix(key, "s")
	}
	return key
}

// dockerShort are the options of dockerd with one letter. An empty name is a
// switch, which sets nothing of interest.
var dockerShort = map[byte]string{'H': "host", 'l': "log-level", 'G': "group", 'D': "", 'v': ""}

// dockerOptions reads a command line of dockerd the way its option library
// does: letters of switches can stand together, and the rest of the word after
// the letter of an option with a value is that value, with or without "=". So
// -H tcp://a, -Htcp://a, -H=tcp://a and -DHtcp://a are the same.
func dockerOptions(l launch) (map[string][]string, error) {
	out := map[string][]string{}
	for i := 1; i < len(l.argv); i++ {
		word := l.argv[i]
		if long, ok := strings.CutPrefix(word, "--"); ok {
			name, value, joined := strings.Cut(long, "=")
			if !joined {
				value = "true"
				if i+1 < len(l.argv) && !strings.HasPrefix(l.argv[i+1], "-") {
					i++
					value = l.argv[i]
				}
			}
			out[name] = append(out[name], value)
			continue
		}
		if !strings.HasPrefix(word, "-") || word == "-" {
			continue
		}
	letters:
		for n := 1; n < len(word); n++ {
			name, known := dockerShort[word[n]]
			rest := word[n+1:]
			switch {
			case !known:
				return nil, fmt.Errorf("%s starts Docker with the option %s, which this engine does not know: %w", l.from, printable(word, 60), errConfSyntax)
			case name == "" && strings.HasPrefix(rest, "="):
				break letters // -D=false
			case name == "":
				continue
			case rest != "":
				out[name] = append(out[name], strings.TrimPrefix(rest, "="))
			case i+1 < len(l.argv):
				i++
				out[name] = append(out[name], l.argv[i])
			}
			break
		}
	}
	return out, nil
}

// readDocker reads daemon.json. The file is not there on a normal
// installation, and then only the options of dockerd count. The context of
// such a setting is "command line". dockerd does not start when an option
// and the file set the same thing.
func readDocker(ctx context.Context, c *collector, path string, keys []string) (*confAnswer, error) {
	launches, err := c.starts(ctx, dockerProgram)
	if err != nil {
		return nil, err
	}
	flags := map[string][]string{}
	seen := ""
	for n, l := range launches {
		if l.argv == nil {
			return nil, fmt.Errorf("%s starts Docker with a script: %w", l.from, errConfSyntax)
		}
		mine, err := dockerOptions(l)
		if err != nil {
			return nil, err
		}
		for _, file := range mine["config-file"] {
			if !c.sameFile(ctx, file, path) {
				return nil, otherFile(l, file)
			}
		}
		if id := fmt.Sprint(mine); n > 0 && id != seen {
			return nil, fmt.Errorf("Docker is started in two ways, with different options: %w", errConfSyntax)
		} else {
			seen = id
		}
		flags = mine
	}

	root := map[string]any{}
	data, err := c.readCounted(ctx, path, DefaultMaxFileBytes)
	switch {
	case isNotExist(err):
	case err != nil:
		return nil, fmt.Errorf("%s: %w", path, err)
	case len(bytes.TrimSpace(data)) > 0:
		d := json.NewDecoder(bytes.NewReader(data))
		d.UseNumber()
		if err := d.Decode(&root); err != nil {
			return nil, fmt.Errorf("%s is not a JSON object, Docker does not start with it: %w", path, errConfSyntax)
		}
		if _, err := d.Token(); !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("%s has text after the JSON object, Docker does not start with it: %w", path, errConfSyntax)
		}
	}

	out := newConfAnswer()
	for _, key := range keys {
		if values, ok := flags[dockerFlag(key)]; ok {
			out.add(key, model.Setting{Value: strings.Join(values, ","), Args: values, Context: "command line", Block: 1})
		}
		names := strings.Split(key, ".")
		var value any = root
		for i, name := range names {
			object, ok := value.(map[string]any)
			if !ok {
				value = nil
				if i > 0 {
					out.setUnknown(key, printable(strings.Join(names[:i], "."), 80)+" is not a group of settings")
				}
				break
			}
			value = object[name]
			if value == nil {
				break
			}
		}
		if value == nil {
			continue
		}
		s, ok := jsonSetting(value)
		if !ok {
			out.setUnknown(key, "its value is a group of settings: ask for one of its parts")
			continue
		}
		out.add(key, s)
	}
	return out, nil
}

// jsonSetting renders a scalar or a list of scalars.
func jsonSetting(value any) (model.Setting, bool) {
	scalar := func(v any) (string, bool) {
		switch t := v.(type) {
		case string:
			return t, true
		case bool:
			return fmt.Sprint(t), true
		case json.Number:
			return t.String(), true
		}
		return "", false
	}
	if list, ok := value.([]any); ok {
		args := []string{}
		for _, item := range list {
			text, ok := scalar(item)
			if !ok {
				return model.Setting{}, false
			}
			args = append(args, text)
		}
		return model.Setting{Value: strings.Join(args, ","), Args: args}, true
	}
	text, ok := scalar(value)
	return model.Setting{Value: text}, ok
}

// --- MongoDB -----------------------------------------------------------------

var mongodProgram = program{names: []string{"mongod"}, units: []string{"mongod.service", "mongodb.service"}, known: []string{"mongod"}}

// mongodFlags maps options of mongod to the key they set. An option that is
// not here makes every key unknown, because it may set any of them.
var mongodFlags = map[string]string{
	"port": "net.port", "bind_ip": "net.bindIp", "bind_ip_all": "net.bindIp", "ipv6": "net.ipv6", "maxConns": "net.maxIncomingConnections",
	"networkMessageCompressors": "net.compression.compressors", "unixSocketPrefix": "net.unixDomainSocket.pathPrefix",
	"nounixsocket": "net.unixDomainSocket.enabled", "tlsMode": "net.tls.mode", "tlsCertificateKeyFile": "net.tls.certificateKeyFile",
	"tlsCAFile": "net.tls.CAFile", "tlsAllowInvalidCertificates": "net.tls.allowInvalidCertificates",
	"tlsAllowInvalidHostnames": "net.tls.allowInvalidHostnames", "tlsAllowConnectionsWithoutCertificates": "net.tls.allowConnectionsWithoutCertificates",
	"tlsDisabledProtocols": "net.tls.disabledProtocols", "auth": "security.authorization", "noauth": "security.authorization",
	"keyFile": "security.keyFile", "clusterAuthMode": "security.clusterAuthMode", "noscripting": "security.javascriptEnabled",
	"dbpath": "storage.dbPath", "storageEngine": "storage.engine", "directoryperdb": "storage.directoryPerDB",
	"logpath": "systemLog.path", "logappend": "systemLog.logAppend", "syslog": "systemLog.destination", "quiet": "systemLog.quiet",
	"fork": "processManagement.fork", "pidfilepath": "processManagement.pidFilePath", "replSet": "replication.replSetName",
	"oplogSize": "replication.oplogSizeMB", "wiredTigerCacheSizeGB": "storage.wiredTiger.engineConfig.cacheSizeGB",
	"configsvr": "sharding.clusterRole", "shardsvr": "sharding.clusterRole",
}

// readMongod reads mongod.conf. Options on the command line go before the
// file.
func readMongod(ctx context.Context, c *collector, path string, keys []string) (*confAnswer, error) {
	launches, err := c.launches(ctx, mongodProgram)
	if err != nil {
		return nil, err
	}
	overridden := map[string]string{}
	for _, l := range launches {
		if l.argv == nil {
			return nil, fmt.Errorf("%s starts mongod with a script: %w", l.from, errConfSyntax)
		}
		file := ""
		for i := 1; i < len(l.argv); i++ {
			word := l.argv[i]
			name, value, joined := strings.Cut(word, "=")
			next := ""
			if i+1 < len(l.argv) {
				next = l.argv[i+1]
			}
			// mongod takes every long option with one dash as well.
			option := strings.TrimPrefix(strings.TrimPrefix(name, "-"), "-")
			key, known := mongodFlags[option]
			switch {
			case !strings.HasPrefix(word, "-"):
				// the value of the option before it
			case option == "f" || option == "config":
				if file = value; !joined {
					file = next
				}
			case known:
				overridden[key] = l.from
			case strings.HasPrefix(word, "-f"):
				file = word[2:]
			case mongodVerboseRE.MatchString(word):
				overridden["systemLog.verbosity"] = l.from
			default:
				return nil, fmt.Errorf("%s starts mongod with the option %s, which this engine does not know: %w", l.from, printable(name, 60), errConfSyntax)
			}
		}
		if file == "" {
			return nil, fmt.Errorf("%s starts mongod without a configuration file: %w", l.from, errConfSyntax)
		}
		if !c.sameFile(ctx, file, path) {
			return nil, otherFile(l, file)
		}
	}
	return mongodSettings(ctx, c, path, keys, overridden)
}

// mongodSettings reads one mongod.conf, or none for an empty path. overridden
// holds the settings that the command line sets, with who sets them.
func mongodSettings(ctx context.Context, c *collector, path string, keys []string, overridden map[string]string) (*confAnswer, error) {
	values := map[string]yamlValue{}
	if path != "" {
		text, err := c.readText(ctx, path)
		if err != nil {
			return nil, err
		}
		if values, err = parseMongodYAML(text); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
	}
	newMongodNames(values)
	out := newConfAnswer()
	for _, key := range keys {
		if from, ok := overridden[key]; ok {
			out.setUnknown(key, "it is set on the command line of "+from)
			continue
		}
		if _, all := values["net.bindIpAll"]; all && key == "net.bindIp" {
			out.setUnknown(key, "net.bindIpAll is set too")
			continue
		}
		v, set := values[key]
		if !set {
			for other := range values {
				if strings.HasPrefix(other, key+".") {
					out.setUnknown(key, "its value is a group of settings: ask for one of its parts")
				}
			}
			continue
		}
		if v.doubt != "" {
			out.setUnknown(key, v.doubt)
			continue
		}
		if oddSwitch(v.text, func(s string) bool { return mongodSwitch[s] }) {
			out.setUnknown(key, "mongod does not accept its value as a switch")
			continue
		}
		out.add(key, model.Setting{Value: v.text})
	}
	return out, nil
}

var mongodVerboseRE = regexp.MustCompile(`^(-v+|--?verbose(=v+)?)$`)

// mongodSSL maps the settings below net.ssl, which are the older names of the
// ones below net.tls, and mongodSSLModes the values of the first one.
var (
	mongodSSL = map[string]string{
		"mode": "mode", "PEMKeyFile": "certificateKeyFile", "PEMKeyPassword": "certificateKeyFilePassword",
		"clusterFile": "clusterFile", "clusterPassword": "clusterPassword", "CAFile": "CAFile", "clusterCAFile": "clusterCAFile",
		"CRLFile": "CRLFile", "allowConnectionsWithoutCertificates": "allowConnectionsWithoutCertificates",
		"allowInvalidCertificates": "allowInvalidCertificates", "allowInvalidHostnames": "allowInvalidHostnames",
		"disabledProtocols": "disabledProtocols", "FIPSMode": "FIPSMode",
		"certificateSelector": "certificateSelector", "clusterCertificateSelector": "clusterCertificateSelector",
	}
	mongodSSLModes = map[string]string{"disabled": "disabled", "allowSSL": "allowTLS", "preferSSL": "preferTLS", "requireSSL": "requireTLS",
		"allowTLS": "allowTLS", "preferTLS": "preferTLS", "requireTLS": "requireTLS"}
)

// newMongodNames adds every setting that has an older name under the name that
// mongod itself prints. Both names for one thing leave open which one counts.
func newMongodNames(values map[string]yamlValue) {
	for old, name := range mongodSSL {
		v, set := values["net.ssl."+old]
		if !set {
			continue
		}
		if old == "mode" && v.doubt == "" {
			if mode, known := mongodSSLModes[v.text]; known {
				v.text = mode
			} else {
				v.doubt = "mongod does not know its value"
			}
		}
		if _, both := values["net.tls."+name]; both {
			v.doubt = "it is set by its older name too, net.ssl." + old
		}
		values["net.tls."+name] = v
	}
}

var mongodSwitch = wordSet("true", "false", "enabled", "disabled", "0", "1")

type yamlValue struct{ text, doubt string }

// parseMongodYAML flattens the document. A key may hold dots, and a group may
// appear twice, but no setting may.
func parseMongodYAML(text string) (map[string]yamlValue, error) {
	out := map[string]yamlValue{}
	d := yaml.NewDecoder(strings.NewReader(text))
	var doc yaml.Node
	if err := d.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		return nil, fmt.Errorf("the file is not valid YAML: %w", errConfSyntax)
	}
	var more yaml.Node
	if err := d.Decode(&more); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("the file holds more than one document: %w", errConfSyntax)
	}
	if len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("the file is not a YAML mapping, mongod may read it in its older format: %w", errConfSyntax)
	}
	var walk func(node *yaml.Node, prefix string, depth int) error
	walk = func(node *yaml.Node, prefix string, depth int) error {
		if depth > maxTreeDepth {
			return fmt.Errorf("the document is nested too deep: %w", errConfSyntax)
		}
		for i := 0; i+1 < len(node.Content); i += 2 {
			k, v := node.Content[i], node.Content[i+1]
			if k.Kind != yaml.ScalarNode {
				return fmt.Errorf("a key is not a name: %w", errConfSyntax)
			}
			key := prefix + k.Value
			value := yamlValue{}
			switch v.Kind {
			case yaml.MappingNode:
				if len(v.Content) > 0 && strings.HasPrefix(v.Content[0].Value, "__") {
					value.doubt = "its value is fetched when mongod starts"
					break
				}
				if err := walk(v, key+".", depth+1); err != nil {
					return err
				}
				continue
			case yaml.ScalarNode:
				if v.Tag == "!!null" {
					value.doubt = "it has no value"
				}
				value.text = v.Value
			case yaml.SequenceNode:
				value.doubt = "its value is a list"
			default:
				value.doubt = "its value is a reference to another part of the file"
			}
			if _, twice := out[key]; twice {
				return fmt.Errorf("the key %s appears twice, mongod does not start with it: %w", printable(key, 80), errConfSyntax)
			}
			out[key] = value
		}
		return nil
	}
	if err := walk(doc.Content[0], "", 0); err != nil {
		return nil, err
	}
	return out, nil
}
