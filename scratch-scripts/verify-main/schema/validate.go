package schema

import (
	"bytes"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"golang.org/x/text/language"
	"golang.org/x/text/message"
)

// Violation is one schema failure at one place in a document.
type Violation struct {
	// Path is a JSON Pointer into the validated document. "" is the root.
	Path string
	// Message says what is wrong at Path.
	Message string
}

func (v Violation) String() string {
	if v.Path == "" {
		return "/: " + v.Message
	}
	return v.Path + ": " + v.Message
}

// Error is returned by Validate when a document does not match its schema.
type Error struct {
	// SchemaRef is the schema id or reference the document was checked against.
	SchemaRef string
	// Violations is never empty. It is sorted by Path, then Message.
	Violations []Violation
}

func (e *Error) Error() string {
	parts := make([]string, 0, len(e.Violations))
	for _, v := range e.Violations {
		parts = append(parts, v.String())
	}
	return fmt.Sprintf("schema %s: %s", shortRef(e.SchemaRef), strings.Join(parts, "; "))
}

func shortRef(ref string) string { return strings.TrimPrefix(ref, BaseURL) }

var (
	compilerOnce sync.Once
	compiler     *jsonschema.Compiler
	compilerErr  error

	compiledMu sync.Mutex
	compiled   = map[string]*jsonschema.Schema{}
)

// refuseLoader makes sure schema compilation never reads a file or a URL.
// Everything the schemas reference is registered from the embedded bytes.
type refuseLoader struct{}

func (refuseLoader) Load(url string) (any, error) {
	return nil, fmt.Errorf("schema %q is not embedded and loading is disabled", url)
}

func newCompiler() (*jsonschema.Compiler, error) {
	c := jsonschema.NewCompiler()
	c.UseLoader(refuseLoader{})
	for id, raw := range All() {
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
		if err != nil {
			return nil, fmt.Errorf("embedded schema %s is not valid JSON: %w", shortRef(id), err)
		}
		if err := c.AddResource(id, doc); err != nil {
			return nil, fmt.Errorf("embedded schema %s: %w", shortRef(id), err)
		}
	}
	return c, nil
}

// Compiled returns the compiled schema for a schema id (DetectionID, IndexID,
// FactsID, ReportID) or for a reference into one of them such as SignatureRef.
// Results are cached. It is safe for concurrent use.
func Compiled(ref string) (*jsonschema.Schema, error) {
	compilerOnce.Do(func() { compiler, compilerErr = newCompiler() })
	if compilerErr != nil {
		return nil, compilerErr
	}
	compiledMu.Lock()
	defer compiledMu.Unlock()
	if s, ok := compiled[ref]; ok {
		return s, nil
	}
	s, err := compiler.Compile(ref)
	if err != nil {
		return nil, fmt.Errorf("compile schema %s: %w", shortRef(ref), err)
	}
	compiled[ref] = s
	return s, nil
}

// Validate checks one JSON document against the schema named by ref. It
// returns nil when the document is valid, *Error when it violates the schema,
// and another error when doc is not JSON or the schema cannot be compiled.
//
// Validate does not parse into Go types, so it can run on untrusted bytes
// before anything else looks at them.
func Validate(ref string, doc []byte) error {
	s, err := Compiled(ref)
	if err != nil {
		return err
	}
	v, err := jsonschema.UnmarshalJSON(bytes.NewReader(doc))
	if err != nil {
		return fmt.Errorf("not valid JSON: %w", err)
	}
	return check(ref, s, v)
}

func check(ref string, s *jsonschema.Schema, v any) error {
	err := s.Validate(v)
	if err == nil {
		return nil
	}
	var ve *jsonschema.ValidationError
	if !errors.As(err, &ve) {
		return err
	}
	out := &Error{SchemaRef: ref}
	seen := map[Violation]bool{}
	printer := message.NewPrinter(language.English)
	var walk func(e *jsonschema.ValidationError)
	walk = func(e *jsonschema.ValidationError) {
		if len(e.Causes) == 0 {
			v := Violation{Path: pointer(e.InstanceLocation), Message: e.ErrorKind.LocalizedString(printer)}
			if !seen[v] {
				seen[v] = true
				out.Violations = append(out.Violations, v)
			}
			return
		}
		for _, c := range e.Causes {
			walk(c)
		}
	}
	walk(ve)
	sort.Slice(out.Violations, func(i, j int) bool {
		a, b := out.Violations[i], out.Violations[j]
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		return a.Message < b.Message
	})
	return out
}

// pointer renders instance location tokens as an RFC 6901 JSON Pointer.
func pointer(tokens []string) string {
	if len(tokens) == 0 {
		return ""
	}
	var b strings.Builder
	for _, t := range tokens {
		b.WriteByte('/')
		t = strings.ReplaceAll(t, "~", "~0")
		t = strings.ReplaceAll(t, "/", "~1")
		b.WriteString(t)
	}
	return b.String()
}
