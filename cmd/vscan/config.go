package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"vscan/internal/content"
	"vscan/internal/scan"
)

// maxConfigBytes caps the configuration file.
const maxConfigBytes = 1 << 20

// config is the file "vscan run --config" reads. examples/vscan.yaml explains
// every key. No key holds a secret.
type config struct {
	Version int `yaml:"version"`
	Content struct {
		Source        string   `yaml:"source"`
		TrustDir      string   `yaml:"trust_dir"`
		StateDir      string   `yaml:"state_dir"`
		PullInterval  duration `yaml:"pull_interval"`
		PullJitter    duration `yaml:"pull_jitter"`
		MaxContentAge duration `yaml:"max_content_age"`
	} `yaml:"content"`
	Scan struct {
		Interval duration `yaml:"interval"`
		Jitter   duration `yaml:"jitter"`
		OnStart  bool     `yaml:"on_start"`
		Strict   bool     `yaml:"strict"`
	} `yaml:"scan"`
	SSH struct {
		KeyFile        string `yaml:"key_file"`
		KnownHostsFile string `yaml:"known_hosts_file"`
	} `yaml:"ssh"`
	Report struct {
		Dir    string `yaml:"dir"`
		Format string `yaml:"format"`
	} `yaml:"report"`
	Targets []string `yaml:"targets"`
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
	c.Report.Format = formatJSON

	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("the file is empty")
		}
		return nil, err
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
		if seen[t] {
			problem("targets[%d]: %s is listed twice", i, t)
		}
		seen[t] = true
		if strings.HasPrefix(t, "ssh://") && c.SSH.KnownHostsFile == "" {
			problem("targets[%d]: an ssh:// target needs ssh.known_hosts_file", i)
		}
	}
	if len(problems) > 0 {
		return nil, errors.New(strings.Join(problems, "; "))
	}
	return &c, nil
}
