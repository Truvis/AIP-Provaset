package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"provaset/internal/content"
	"provaset/internal/scan"
)

// maxConfigBytes caps the configuration file.
const maxConfigBytes = 1 << 20

// config is the file "provaset run --config" reads. examples/provaset.yaml explains
// every key. No key holds a secret.
type config struct {
	Version int           `yaml:"version"`
	Content contentConfig `yaml:"content"`
	Scan    scanConfig    `yaml:"scan"`
	SSH     sshConfig     `yaml:"ssh"`
	Report  reportConfig  `yaml:"report"`
	// RulesFile says where real tests run (package policy).
	RulesFile string `yaml:"rules_file"`
	// DevicesFile says which identity of each device a person has approved, and where its
	// secrets lie (device.ReadAccess).
	DevicesFile string     `yaml:"devices_file"`
	Targets     targetList `yaml:"targets"`
}

type contentConfig struct {
	Source        string   `yaml:"source"`
	AddedSource   string   `yaml:"added_source"`
	TrustDir      string   `yaml:"trust_dir"`
	StateDir      string   `yaml:"state_dir"`
	PullInterval  duration `yaml:"pull_interval"`
	PullJitter    duration `yaml:"pull_jitter"`
	MaxContentAge duration `yaml:"max_content_age"`
}

type scanConfig struct {
	Interval duration `yaml:"interval"`
	Jitter   duration `yaml:"jitter"`
	OnStart  bool     `yaml:"on_start"`
	Strict   bool     `yaml:"strict"`
	// ThreatReports is false for an organisation that does not want links to
	// published threat reports.
	ThreatReports bool `yaml:"threat_reports"`
}

type sshConfig struct {
	KeyFile        string `yaml:"key_file"`
	KnownHostsFile string `yaml:"known_hosts_file"`
}

type reportConfig struct {
	Dir    string `yaml:"dir"`
	Format string `yaml:"format"`
}

// targetList is the list of targets. A target that ends in a colon needs
// quotes: YAML reads "- local:" as a key without a value.
type targetList []string

func (l *targetList) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind != yaml.SequenceNode {
		return &yaml.TypeError{Errors: []string{fmt.Sprintf("line %d: targets must be a list, one \"- target\" per line", n.Line)}}
	}
	var problems []string
	for _, item := range n.Content {
		switch {
		case item.Kind == yaml.ScalarNode && item.Tag == "!!str":
			*l = append(*l, item.Value)
		case item.Kind == yaml.MappingNode && len(item.Content) == 2 && item.Content[1].Tag == "!!null":
			problems = append(problems, fmt.Sprintf("line %d: write the target in quotes: \"%s:\"", item.Line, item.Content[0].Value))
		default:
			problems = append(problems, fmt.Sprintf("line %d: a target must be text. Write it in quotes", item.Line))
		}
	}
	if len(problems) > 0 {
		return &yaml.TypeError{Errors: problems}
	}
	return nil
}

var (
	yamlUnknownKey = regexp.MustCompile(`^line (\d+): field (.+) not found in type (\S+)$`)
	yamlWrongKind  = regexp.MustCompile("^line (\\d+): cannot unmarshal !!(\\w+)(?: `(.*)`)? into (.+)$")
)

// explainYAML rewrites what the YAML library says about a value that does
// not fit, which is written for the authors of Go programs.
func explainYAML(err error) error {
	var te *yaml.TypeError
	if !errors.As(err, &te) {
		return err
	}
	sections := map[string]string{
		"main.config": "at the top level", "main.contentConfig": "in content", "main.scanConfig": "in scan",
		"main.sshConfig": "in ssh", "main.reportConfig": "in report",
	}
	kinds := map[string]string{"bool": "true or false", "int": "a whole number", "string": "text"}
	out := make([]string, len(te.Errors))
	for i, line := range te.Errors {
		out[i] = line
		if m := yamlUnknownKey.FindStringSubmatch(line); m != nil && sections[m[3]] != "" {
			out[i] = fmt.Sprintf("line %s: unknown key %q %s", m[1], m[2], sections[m[3]])
		} else if m := yamlWrongKind.FindStringSubmatch(line); m != nil {
			want := kinds[m[4]]
			if want == "" {
				want = "a block of settings, one \"key: value\" per line"
			}
			out[i] = fmt.Sprintf("line %s: this must be %s", m[1], want)
			if m[3] != "" {
				out[i] = fmt.Sprintf("line %s: %q must be %s", m[1], m[3], want)
			}
		}
	}
	return errors.New(strings.Join(out, "; "))
}

// duration is a Go duration in the file: 90s, 10m, 6h, or 0.
type duration time.Duration

func (d *duration) UnmarshalYAML(n *yaml.Node) error {
	v, err := time.ParseDuration(n.Value)
	if n.Kind != yaml.ScalarNode || err != nil || v < 0 {
		return fmt.Errorf("line %d: %q is not a duration such as 90s, 10m or 6h", n.Line, n.Value)
	}
	*d = duration(v)
	return nil
}

// parseConfig decodes and checks a configuration. Unknown keys, repeated
// keys and a second YAML document are errors, so that a typing mistake cannot
// silently switch a setting off. Every problem found is reported.
func parseConfig(data []byte) (*config, error) {
	var c config
	// Settings that may be left out.
	c.Scan.OnStart = true
	c.Scan.ThreatReports = true
	c.Report.Format = formatJSON

	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("the file is empty")
		}
		return nil, explainYAML(err)
	}
	if err := dec.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return nil, errors.New("the file holds more than one YAML document")
	}

	var problems []string
	problem := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }
	if c.Version != 1 {
		problem("version must be 1")
	}
	for _, f := range []struct{ name, value string }{
		{"content.source", c.Content.Source},
		{"content.trust_dir", c.Content.TrustDir},
		{"content.state_dir", c.Content.StateDir},
		{"report.dir", c.Report.Dir},
	} {
		if strings.TrimSpace(f.value) == "" {
			problem("%s is required", f.name)
		}
	}
	if strings.TrimSpace(c.Content.Source) != "" {
		if err := content.CheckSource(c.Content.Source); err != nil {
			problem("content.source: %v", err)
		}
	}
	if strings.TrimSpace(c.Content.AddedSource) != "" {
		if err := content.CheckSource(c.Content.AddedSource); err != nil {
			problem("content.added_source: %v", err)
		}
	}
	if c.Content.PullInterval <= 0 {
		problem("content.pull_interval is required and must be more than 0")
	}
	if c.Scan.Interval <= 0 {
		problem("scan.interval is required and must be more than 0")
	}
	if c.Report.Format != formatJSON && c.Report.Format != formatTable {
		problem("report.format must be json or table")
	}
	if len(c.Targets) == 0 {
		problem("targets needs at least one entry")
	}
	seen := map[string]bool{}
	for i, t := range c.Targets {
		if err := scan.CheckTarget(t); err != nil {
			problem("targets[%d]: %v", i, err)
			continue
		}
		if strings.HasPrefix(t, "facts:") {
			problem("targets[%d]: a recorded file does not change by itself. Check it with \"provaset scan\"", i)
		}
		if seen[t] {
			problem("targets[%d]: %s is listed twice", i, t)
		}
		seen[t] = true
		if scan.NeedsHostKey(t) && c.SSH.KnownHostsFile == "" {
			problem("targets[%d]: an ssh:// target needs ssh.known_hosts_file", i)
		}
	}
	if len(problems) > 0 {
		return nil, errors.New(strings.Join(problems, "; "))
	}
	return &c, nil
}
