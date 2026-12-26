package logs

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// factGroups are the groups of a facts document in the order of the page.
var factGroups = []string{"os", "pkg", "kernel", "kmod", "unit", "proc", "listeners", "instances", "product", "sshd", "nginx", "httpd", "php", "kv", "ini", "directives", "xmlconf", "jsonconf", "yamlconf", "sysctl", "file", "unknown"}

func groupTitle(key string) string {
	switch key {
	case "unknown":
		return "What could not be read"
	case "kv", "ini", "directives", "xmlconf", "jsonconf", "yamlconf":
		return "Settings from files (" + key + ")"
	}
	return core.FactTitle(key)
}

// factsOf reads the facts behind a run.
func (s *Service) factsOf(ctx context.Context, scanID string, position int) (run core.RunLog, digest string, data []byte, err error) {
	if !core.ValidID(scanID) || position < 0 {
		return run, "", nil, notFound("log")
	}
	_, err = read(ctx, s, func(ctx context.Context, r core.Reader) (_ bool, err error) {
		if run, err = r.RunLogOf(ctx, scanID, position); err != nil {
			return false, err
		}
		if digest, err = r.FactsOfRun(ctx, run.ID); err != nil {
			return false, err
		}
		data, err = r.FactsDocument(ctx, digest)
		return err == nil, err
	})
	return run, digest, data, err
}

func (s *Service) Facts(ctx context.Context, p core.Principal, scanID string, position int, group string, page core.Page) (core.RunFacts, error) {
	out := core.RunFacts{Groups: []core.FactGroup{}, List: core.List[core.FactRow]{Items: []core.FactRow{}}}
	if err := p.Require(core.RoleOperator); err != nil {
		return out, err
	}
	_, digest, data, err := s.factsOf(ctx, scanID, position)
	if err != nil {
		return out, err
	}
	out.SHA256, out.Bytes = digest, len(data)
	groups, err := splitFacts(data)
	if err != nil {
		return out, err
	}
	for _, key := range factGroups {
		if rows := groups[key]; len(rows) > 0 {
			out.Groups = append(out.Groups, core.FactGroup{Key: key, Name: groupTitle(key), N: len(rows)})
		}
	}
	if out.Group = group; group == "" && len(out.Groups) > 0 {
		out.Group = out.Groups[0].Key
	}
	if group != "" && !slices.Contains(factGroups, group) {
		return out, core.Invalidf("group", "There is no group %q in the facts.", core.Visible(group, 40))
	}
	out.List, err = cutPage("facts-"+out.Group, groups[out.Group], page)
	return out, err
}

// splitFacts takes a document apart into rows of a name and a value, by group.
func splitFacts(data []byte) (map[string][]core.FactRow, error) {
	var f model.Facts
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("the stored facts are damaged: %w", err)
	}
	out := map[string][]core.FactRow{}
	add := func(group, name, value string) {
		out[group] = append(out[group], core.FactRow{Name: core.Visible(name, 300), Value: core.Visible(value, 1000)})
	}
	for _, name := range slices.Sorted(maps.Keys(f.Pkg)) {
		p := f.Pkg[name]
		value := p.Version
		if p.Source != "" && p.Source != name {
			value += ", from " + p.Source
			if p.SourceVersion != "" && p.SourceVersion != p.Version {
				value += " " + p.SourceVersion
			}
		}
		if p.Module != "" {
			value += ", module " + p.Module
		}
		add("pkg", name, value)
	}
	for _, l := range f.Listeners {
		add("listeners", l.Proto+" "+l.Address+" port "+strconv.Itoa(l.Port), l.Process)
	}
	for _, u := range f.Unknown {
		add("unknown", u.Path, u.Reason)
	}
	// The other groups are small, and their names are those of the document.
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	for _, key := range factGroups {
		if raw := doc[key]; raw != nil && out[key] == nil && key != "pkg" && key != "listeners" && key != "unknown" {
			var v any
			if err := json.Unmarshal(raw, &v); err != nil {
				return nil, err
			}
			flatten("", v, func(name, value string) { add(key, name, value) })
		}
	}
	return out, nil
}

// flatten writes a value of JSON as names and values.
func flatten(name string, v any, add func(name, value string)) {
	join := func(part string) string {
		if name == "" {
			return part
		}
		return name + " " + part
	}
	switch x := v.(type) {
	case map[string]any:
		if len(x) == 0 {
			add(name, "nothing is set")
		}
		for _, k := range slices.Sorted(maps.Keys(x)) {
			flatten(join(k), x[k], add)
		}
	case []any:
		plain := make([]string, 0, len(x))
		for _, e := range x {
			switch e.(type) {
			case map[string]any, []any:
			default:
				plain = append(plain, fmt.Sprint(e))
			}
		}
		if len(plain) == len(x) {
			add(name, strings.Join(plain, ", "))
			return
		}
		for i, e := range x {
			flatten(join(strconv.Itoa(i+1)), e, add)
		}
	default:
		add(name, fmt.Sprint(x))
	}
}

func (s *Service) DownloadFacts(ctx context.Context, p core.Principal, scanID string, position int, w io.Writer) error {
	if err := p.Require(core.RoleAdmin); err != nil {
		return err
	}
	run, digest, data, err := s.factsOf(ctx, scanID, position)
	if err != nil {
		return err
	}
	if err := s.note(ctx, p, ActionFactsDownload, run, map[string]string{"sha256": digest}); err != nil {
		return err
	}
	_, err = w.Write(data)
	return err
}
