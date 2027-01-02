package web

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"provaset/internal/brand"
	"provaset/internal/console/core"
	"provaset/internal/model"
)

var openAPIFile = filepath.Join("..", "..", "..", "docs", "openapi.yaml")

// TestOpenAPI makes docs/openapi.yaml from the route table and the Go types
// of the API, and compares it with the file. A change of the API shows up as a
// change of the file.
//
//	go test ./internal/console/web -run TestOpenAPI -update
func TestOpenAPI(t *testing.T) {
	made := describeAPI(t, newServer(t, nil).Routes())
	if *update {
		if err := os.WriteFile(openAPIFile, made, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	file, err := os.ReadFile(openAPIFile)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(file, made) {
		t.Error("docs/openapi.yaml does not describe the API as it is. Run this test with -update and read the difference.")
	}

	// The comparison with the route table does not trust the generator.
	var doc struct {
		OpenAPI string `yaml:"openapi"`
		Paths   map[string]map[string]struct {
			OperationID string                          `yaml:"operationId"`
			Role        string                          `yaml:"x-role"`
			Parameters  []struct{ Name, In string }     `yaml:"parameters"`
			Body        any                             `yaml:"requestBody"`
			Responses   map[string]map[string]yaml.Node `yaml:"responses"`
		} `yaml:"paths"`
		Components struct {
			Schemas map[string]yaml.Node `yaml:"schemas"`
		} `yaml:"components"`
	}
	if err := yaml.Unmarshal(file, &doc); err != nil {
		t.Fatal(err)
	}
	described, ids := map[string]bool{}, map[string]bool{}
	for path, methods := range doc.Paths {
		for method, op := range methods {
			described[strings.ToUpper(method)+" "+path+" "+op.Role] = true
			if ids[op.OperationID] {
				t.Errorf("two operations have the id %q", op.OperationID)
			}
			ids[op.OperationID] = true
			for _, name := range regexp.MustCompile(`\{(\w+)\}`).FindAllStringSubmatch(path, -1) {
				if !slices.ContainsFunc(op.Parameters, func(p struct{ Name, In string }) bool { return p.Name == name[1] && p.In == "path" }) {
					t.Errorf("%s %s does not describe {%s}", method, path, name[1])
				}
			}
			for _, code := range []string{"400", "401", "403", "404", "429"} {
				if op.Responses[code] == nil {
					t.Errorf("%s %s does not describe the answer %s", method, path, code)
				}
			}
		}
	}
	n := 0
	for _, r := range newServer(t, nil).Routes() {
		if !r.API() {
			continue
		}
		n++
		name := r.Method + " " + r.Pattern + " " + r.Access.String()
		if !described[name] {
			t.Errorf("the file does not have %s", name)
		}
		delete(described, name)
	}
	if n < 60 || len(described) > 0 {
		t.Errorf("%d routes. The file has routes that do not exist: %v", n, described)
	}
	for _, name := range regexp.MustCompile(`#/components/schemas/([\w.]+)`).FindAllStringSubmatch(string(file), -1) {
		if _, ok := doc.Components.Schemas[name[1]]; !ok {
			t.Errorf("the schema %s is not there", name[1])
		}
	}
	for _, never := range []string{"private_key", "passphrase", "password", "secret"} {
		if regexp.MustCompile(`(?m)^\s+` + never + `:`).Match(file) {
			t.Errorf("a schema of the API has a field %q", never)
		}
	}
}

// ordered is a YAML mapping that keeps its order.
type ordered []pair

type pair struct {
	key   string
	value any
}

func (o ordered) MarshalYAML() (any, error) {
	n := &yaml.Node{Kind: yaml.MappingNode}
	for _, p := range o {
		var k, v yaml.Node
		if err := k.Encode(p.key); err != nil {
			return nil, err
		}
		if err := v.Encode(p.value); err != nil {
			return nil, err
		}
		n.Content = append(n.Content, &k, &v)
	}
	return n, nil
}

// enums are the types with a fixed list of values.
var enums = map[reflect.Type][]string{}

func enum[T ~string](values []T) { enums[reflect.TypeFor[T]()] = strs(values) }

func init() {
	enum(core.AllRoles())
	enum(core.FindingStates())
	enum(core.MachineSystems())
	enum(append(core.ShownVerdicts(), model.VerdictNotAffected, model.VerdictNotApplicable))
	enum(model.Levels())
	enum(model.DataKinds())
	enum(core.WorkStates())
	enum(core.ExceptionKinds())
	enum(core.ExceptionScopes())
	enum(core.Faults())
	enum(core.EndReasons())
	enum(core.Importances())
	enum(core.Reaches())
	enum(core.ScanStates())
	enum(core.TargetStates())
	enum(append(core.CadenceKinds(), core.CadenceOnce))
	enum(core.AllReportTypes())
	enum(core.ReportDetails())
	enum(core.BasketKinds())
	enum(core.EventKinds())
	enum(core.Causes())
	enum(core.FixKinds())
	enum(core.RestartKinds())
	enum([]core.PortsState{core.PortsRead, core.PortsNotAsked, core.PortsUnread})
	enum(core.ProgramWhys())
	enum([]core.AnswerChange{core.AnswerNew, core.AnswerGone, core.AnswerAnother})
	enum(core.ContentsKinds())
	enum(core.ContentsSteps())
	enum(model.UseStates())
	enum(model.UseHows())
	enum(model.Reaches())
	enum([]model.ToFixStart{model.StartMachine, model.StartPrograms})
	enum(core.ErrorKinds())
	enum(core.Codes())
	enum([]core.ScanKind{core.KindScan, core.KindAccess})
	enum([]core.ScanTrigger{core.TriggerManual, core.TriggerSchedule, core.TriggerAPI})
	enum([]core.AccessKind{core.AccessSSH, core.AccessWeb, core.AccessRootfs})
	enum(core.AllReportFormats())
	enum([]core.ReportState{core.ReportQueued, core.ReportRunning, core.ReportReady, core.ReportFailed})
	enum([]core.Origin{core.OriginDetection, core.OriginFeed})
	enum([]core.PrincipalKind{core.KindUser, core.KindToken, core.KindSystem})
	enum([]core.HostKeyStatus{core.HostKeyNone, core.HostKeyWaiting, core.HostKeyApproved, core.HostKeyChanged, core.HostKeyRefused})
	enum(core.StartViews())
	enum(core.Catalogue())
	enum(core.TaskStates())
	enum([]core.TaskKind{core.TaskUpdate, core.TaskSetting})
	enum([]core.TaskMachineState{core.MachineLeft, core.MachineProven, core.MachineAccepted, core.MachineGone})
	enum([]core.TaskEventKind{core.TaskCreated, core.TaskMoved, core.TaskAssigned, core.TaskDated, core.TaskTicket, core.TaskGrew, core.TaskJoined, core.TaskProved, core.TaskBack, core.TaskNotFixed, core.TaskEnded})
	enum(core.WatchKinds())
	enum(core.InboxKinds())
	enum([]core.RequestKind{core.RequestDate, core.RequestOwner})
	enum(core.GroupBys())
	enum(core.DueSpans())
	enum(core.BoardStates())
	enum(core.ActivityKinds())
	enum(core.ActivityScanKinds())
	enum(core.FilterPages())
	enum(core.Palettes())
	enum(core.Modes())
	enum(core.Densities())
	enum([]core.Near{core.NearExposed, core.NearUnknown})
	enum(core.LinkTargets())
	enum(core.LogKinds())
	enum(core.LogLevels())
	enum(core.LogResults())
	enum(core.LogGroupBys())
	enum([]core.LogChangeKind{core.LogLost, core.LogAgain, core.LogVerdict, core.LogBroken, core.LogRepair, core.LogSlower, core.LogGone, core.LogNew})
	enum(model.WhyAnswers())
	enum(model.WhyMarks())
	enum(core.LinkKinds())
	enum([]core.AnswerCase{core.AnswerNoMachine, core.AnswerNotScanned, core.AnswerAttacked, core.AnswerExposed, core.AnswerByVersion, core.AnswerUndecided, core.AnswerGaps, core.AnswerClean})
	enum([]core.DiscoveryState{core.DiscoveryQueued, core.DiscoveryRunning, core.DiscoveryCompleted, core.DiscoveryFailed, core.DiscoveryCancelled, core.DiscoveryInterrupted})
}

// schemas collects the types that the API uses.
type schemas struct {
	t    *testing.T
	seen map[string]any
	from map[string]reflect.Type
}

func (s *schemas) name(t reflect.Type) string {
	name := t.Name()
	if t == reflect.TypeFor[model.Finding]() {
		return "ScannerFinding" // what the scanner said, inside of a finding of the console
	}
	if elem, ok := strings.CutPrefix(name, "List["); ok {
		elem = strings.TrimSuffix(elem, "]")
		return elem[strings.LastIndex(elem, ".")+1:] + "List"
	}
	return name
}

func (s *schemas) of(t reflect.Type) any {
	if values, ok := enums[t]; ok {
		return ordered{{"type", "string"}, {"enum", values}}
	}
	switch t {
	case reflect.TypeFor[time.Time]():
		return ordered{{"type", "string"}, {"format", "date-time"}}
	case reflect.TypeFor[[]byte]():
		return ordered{{"type", "string"}, {"contentEncoding", "base64"}}
	case reflect.TypeFor[model.KeyList]():
		return ordered{{"type", "array"}, {"items", ordered{{"type", "string"}}}}
	}
	if t.Implements(reflect.TypeFor[json.Marshaler]()) || reflect.PointerTo(t).Implements(reflect.TypeFor[json.Marshaler]()) {
		s.t.Errorf("%s writes its own JSON, and this generator does not know which", t)
	}
	switch t.Kind() {
	case reflect.String:
		return ordered{{"type", "string"}}
	case reflect.Bool:
		return ordered{{"type", "boolean"}}
	case reflect.Int, reflect.Int64, reflect.Uint8, reflect.Uint64:
		return ordered{{"type", "integer"}}
	case reflect.Float64:
		return ordered{{"type", "number"}}
	case reflect.Slice:
		return ordered{{"type", "array"}, {"items", s.of(t.Elem())}}
	case reflect.Map:
		return ordered{{"type", "object"}, {"additionalProperties", s.of(t.Elem())}}
	case reflect.Interface:
		return ordered{}
	case reflect.Pointer:
		return ordered{{"anyOf", []any{s.of(t.Elem()), ordered{{"type", "null"}}}}}
	case reflect.Struct:
		name := s.name(t)
		if other, ok := s.from[name]; ok && other != t {
			s.t.Errorf("two types have the name %s: %s and %s", name, other, t)
		} else if !ok {
			s.from[name] = t
			s.seen[name] = nil // for a type that contains itself
			s.seen[name] = s.object(t)
		}
		return ordered{{"$ref", "#/components/schemas/" + name}}
	}
	s.t.Errorf("the API uses a %s", t)
	return nil
}

func (s *schemas) object(t reflect.Type) any {
	properties, required := ordered{}, []string{}
	var add func(t reflect.Type)
	add = func(t reflect.Type) {
		for i := range t.NumField() {
			f := t.Field(i)
			tag, options, _ := strings.Cut(f.Tag.Get("json"), ",")
			if f.Anonymous && tag == "" {
				add(f.Type)
				continue
			}
			if tag == "-" || !f.IsExported() {
				continue
			}
			if tag == "" {
				s.t.Errorf("%s.%s has no name in JSON", t, f.Name)
			}
			// A field of the outer type hides one of an embedded type.
			if slices.ContainsFunc(properties, func(p pair) bool { return p.key == tag }) {
				continue
			}
			properties = append(properties, pair{tag, s.of(f.Type)})
			if !strings.Contains(options, "omit") {
				required = append(required, tag)
			}
		}
	}
	add(t)
	out := ordered{{"type", "object"}}
	if len(required) > 0 {
		out = append(out, pair{"required", required})
	}
	return append(out, pair{"properties", properties})
}

// describe writes the description of the API.
func describeAPI(t *testing.T, routes []Route) []byte {
	s := &schemas{t: t, seen: map[string]any{}, from: map[string]reflect.Type{}}
	failure := func(text string) any {
		return ordered{{"description", text}, {"content", ordered{{"application/json", ordered{{"schema", s.of(reflect.TypeFor[ErrorBody]())}}}}}}
	}
	paths := ordered{}
	at := map[string]int{}
	for _, r := range routes {
		if !r.API() {
			continue
		}
		id := strings.ToLower(r.Method)
		for _, part := range strings.FieldsFunc(strings.TrimPrefix(r.Pattern, "/api/v1/"), func(c rune) bool { return strings.ContainsRune("/{}-", c) }) {
			id += strings.ToUpper(part[:1]) + part[1:]
		}
		op := ordered{{"operationId", id}, {"summary", r.Doc.Summary}, {"tags", []string{strings.Split(strings.TrimPrefix(r.Pattern, "/api/v1/"), "/")[0]}}, {"x-role", r.Access.String()}}
		parameters := []any{}
		for _, name := range regexp.MustCompile(`\{(\w+)\}`).FindAllStringSubmatch(r.Pattern, -1) {
			parameters = append(parameters, ordered{{"name", name[1]}, {"in", "path"}, {"required", true}, {"schema", ordered{{"type", "string"}}}})
		}
		for _, q := range r.Doc.Query {
			name, text, ok := strings.Cut(q, ": ")
			if !ok {
				t.Errorf("%s: the parameter %q has no description", r.name(), q)
			}
			p := ordered{{"name", name}, {"in", "query"}, {"description", text}}
			switch {
			case strings.Contains(text, "Repeat it"):
				p = append(p, pair{"schema", ordered{{"type", "array"}, {"items", ordered{{"type", "string"}}}}}, pair{"explode", true})
			case name == "limit":
				usual := core.DefaultPageSize
				if strings.Contains(text, "The usual number is 200") { // the lines of a log
					usual = core.MaxLogPage
				}
				p = append(p, pair{"schema", ordered{{"type", "integer"}, {"minimum", 1}, {"maximum", core.MaxPageSize}, {"default", usual}}})
			default:
				p = append(p, pair{"schema", ordered{{"type", "string"}}})
			}
			parameters = append(parameters, p)
		}
		if len(parameters) > 0 {
			op = append(op, pair{"parameters", parameters})
		}
		if r.Doc.Body != nil {
			op = append(op, pair{"requestBody", ordered{{"required", true}, {"content", ordered{{"application/json", ordered{{"schema", s.of(reflect.TypeOf(r.Doc.Body))}}}}}}})
		}
		code, answer := r.Doc.Status, ordered{{"description", "Done"}}
		if code == 0 {
			code = 200
		}
		switch {
		case r.Doc.Answer != nil:
			answer = append(answer, pair{"content", ordered{{"application/json", ordered{{"schema", s.of(reflect.TypeOf(r.Doc.Answer))}}}}})
		case r.Doc.File != "":
			answer = append(answer, pair{"content", ordered{{r.Doc.File, ordered{{"schema", ordered{{"type", "string"}, {"contentMediaType", r.Doc.File}}}}}}})
		case code != 204:
			t.Errorf("%s does not say what it answers", r.name())
		}
		responses := ordered{{fmt.Sprint(code), answer}, {"400", ordered{{"$ref", "#/components/responses/Invalid"}}}, {"401", ordered{{"$ref", "#/components/responses/Unauthenticated"}}},
			{"403", ordered{{"$ref", "#/components/responses/Forbidden"}}}, {"404", ordered{{"$ref", "#/components/responses/NotFound"}}}}
		if r.Method != get {
			responses = append(responses, pair{"409", ordered{{"$ref", "#/components/responses/Conflict"}}})
		}
		responses = append(responses, pair{"429", ordered{{"$ref", "#/components/responses/TooMany"}}})
		op = append(op, pair{"responses", responses})
		i, ok := at[r.Pattern]
		if !ok {
			i = len(paths)
			at[r.Pattern] = i
			paths = append(paths, pair{r.Pattern, ordered{}})
		}
		paths[i].value = append(paths[i].value.(ordered), pair{strings.ToLower(r.Method), op})
	}
	responses := ordered{
		{"Invalid", failure("The input is wrong. fields has every problem")},
		{"Unauthenticated", failure("The token is missing, wrong, expired or revoked")},
		{"Forbidden", failure("The token does not have the role in x-role, or the action needs a person")},
		{"NotFound", failure("There is no such object")},
		{"Conflict", failure("The state of the system does not allow it")},
		{"TooMany", failure("Too many requests. Retry-After says when to try again")},
	}
	names := []string{}
	for name := range s.seen {
		names = append(names, name)
	}
	slices.Sort(names)
	types := ordered{}
	for _, name := range names {
		types = append(types, pair{name, s.seen[name]})
	}
	doc := ordered{
		{"openapi", "3.1.0"},
		{"info", ordered{{"title", brand.Name + " API"}, {"version", "v1"}, {"description", "Made from the route table of the console. Do not edit it by hand: see internal/console/web/openapi_test.go.\n\n" +
			"Send a token as \"Authorization: Bearer <token>\". An admin makes tokens in the console under Settings. A token has roles, and x-role names the one that a call needs. " +
			"admin includes operator, operator and reviewer include viewer.\n\n" +
			"Lists have items and next. Send next as the parameter cursor to get the following page. A list without next is the last page. " +
			"Changes to many objects take up to 1000 ids, or a filter with the text of the query of a list.\n\n" +
			"Text that comes from a machine or from detection content is not trusted. Escape it before you show it.\n"}}},
		{"servers", []any{ordered{{"url", "/"}}}},
		{"security", []any{ordered{{"token", []string{}}}}},
		{"paths", paths},
		{"components", ordered{
			{"securitySchemes", ordered{{"token", ordered{{"type", "http"}, {"scheme", "bearer"}}}}},
			{"responses", responses}, {"schemas", types}}},
	}
	var b bytes.Buffer
	enc := yaml.NewEncoder(&b)
	enc.SetIndent(2)
	if err := enc.Encode(doc); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}
