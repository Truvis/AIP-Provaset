package web

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
)

var referenceFile = filepath.Join("..", "..", "..", "docs", "CONSOLE_API.md")

const (
	referenceBegins = "<!-- pages: written by go test ./internal/console/web -run TestPageReference -update -->\n"
	referenceEnds   = "<!-- end of pages -->\n"
)

// TestPageReference writes the list of pages in docs/CONSOLE_API.md section
// 12.4 from the route table, the types of the pages and the examples, and
// compares it with the file.
//
//	go test ./internal/console/web -run TestPageReference -update
func TestPageReference(t *testing.T) {
	made := reference(t)
	file, err := os.ReadFile(referenceFile)
	if err != nil {
		t.Fatal(err)
	}
	before, rest, ok := strings.Cut(string(file), referenceBegins)
	old, after, ok2 := strings.Cut(rest, referenceEnds)
	if !ok || !ok2 {
		t.Fatal("docs/CONSOLE_API.md has no place for the list of pages")
	}
	if *update {
		if err := os.WriteFile(referenceFile, []byte(before+referenceBegins+made+referenceEnds+after), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	if old != made {
		t.Error("the list of pages in docs/CONSOLE_API.md is not the one of the code. Run this test with -update.")
	}
}

// declarations returns the source of every type of this package.
func declarations(t *testing.T) map[string]string {
	set := token.NewFileSet()
	out := map[string]string{}
	files, _ := filepath.Glob("*.go")
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(set, name, nil, parser.ParseComments)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			g, ok := d.(*ast.GenDecl)
			if !ok || g.Tok != token.TYPE || len(g.Specs) != 1 {
				continue
			}
			var b bytes.Buffer
			config := printer.Config{Mode: printer.UseSpaces | printer.TabIndent, Tabwidth: 4}
			if err := config.Fprint(&b, set, &printer.CommentedNode{Node: g, Comments: f.Comments}); err != nil {
				t.Fatal(err)
			}
			out[g.Specs[0].(*ast.TypeSpec).Name.Name] = b.String()
		}
	}
	return out
}

// handlerName is the name of the method that answers a route.
func handlerName(r Route) string {
	name := runtime.FuncForPC(reflect.ValueOf(r.Handler).Pointer()).Name()
	name = strings.TrimSuffix(name[strings.LastIndex(name, ")")+1:], "-fm")
	name = strings.TrimPrefix(name, ".")
	name, _, _ = strings.Cut(name, ".")
	return name
}

func reference(t *testing.T) string {
	source := declarations(t)
	var b strings.Builder
	line := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
	routes := (&Server{}).Routes()
	access := func(r Route) string {
		if r.Proof {
			return r.Access.String() + ", fresh proof"
		}
		return r.Access.String()
	}
	shown := map[reflect.Type]bool{reflect.TypeFor[Problems](): true, reflect.TypeFor[Secret](): true, reflect.TypeFor[Date](): true, reflect.TypeFor[Query](): true, reflect.TypeFor[Upload](): true,
		reflect.TypeFor[Selection](): true}
	// types prints a type of this package and those that it uses.
	var types func(reflect.Type)
	types = func(typ reflect.Type) {
		for typ.Kind() == reflect.Pointer || typ.Kind() == reflect.Slice || typ.Kind() == reflect.Map {
			typ = typ.Elem()
		}
		if typ.PkgPath() != reflect.TypeFor[Route]().PkgPath() || shown[typ] {
			return
		}
		shown[typ] = true
		line("%s\n", source[typ.Name()])
		if typ.Kind() == reflect.Struct {
			for i := range typ.NumField() {
				types(typ.Field(i).Type)
			}
		}
	}
	examples, _ := filepath.Glob("testdata/pages/*.json")
	done := map[string]bool{"": true}
	for _, first := range routes {
		for _, page := range []string{first.Page, first.Also} {
			if done[page] {
				continue
			}
			done[page] = true
			line("#### `%s`\n", page)
			line("| Route | Who | Handler | Form |\n| --- | --- | --- | --- |")
			var forms []reflect.Type
			for _, r := range routes {
				if r.Page != page && r.Also != page {
					continue
				}
				form := ""
				if r.Form != nil {
					if form = reflect.TypeOf(r.Form).Name(); form == "" {
						form = "no field"
					} else {
						form = "`" + form + "`"
						forms = append(forms, reflect.TypeOf(r.Form))
					}
				}
				line("| `%s %s` | %s | `%s` | %s |", r.Method, r.Pattern, access(r), handlerName(r), form)
			}
			var files []string
			for _, e := range examples {
				name := strings.TrimSuffix(filepath.Base(e), ".json")
				if base, _, _ := strings.Cut(name, "."); base == page {
					files = append(files, "`"+name+".json`")
				}
			}
			line("\nExamples: %s\n", strings.Join(files, ", "))
			before := b.Len()
			line("```go")
			begin := b.Len()
			types(pageTypes[page])
			for _, f := range forms {
				types(f)
			}
			if b.Len() == begin {
				text := b.String()[:before]
				b.Reset()
				b.WriteString(text)
				line("The data is `%s`, and its types stand further up.\n", pageTypes[page].Name())
				continue
			}
			text := strings.TrimRight(b.String(), "\n")
			b.Reset()
			b.WriteString(text)
			line("\n```\n")
		}
	}
	line("#### Forms and downloads without a page of their own\n")
	line("The answer to a form is a redirect, to `next` when the form names a page. A problem is an error page.\n")
	line("| Route | Who | Handler | Fields |\n| --- | --- | --- | --- |")
	for _, r := range routes {
		if r.API() || r.Page != "" || r.Access.kind == accessAlways {
			continue
		}
		fieldsOf := "a file"
		if r.Method == post {
			var names []string
			for f := range fields(reflect.TypeOf(r.Form)) {
				names = append(names, "`"+f.Tag.Get("form")+"`")
			}
			if fieldsOf = strings.Join(slices.Compact(names), ", "); fieldsOf == "" {
				fieldsOf = "none"
			}
		}
		line("| `%s %s` | %s | `%s` | %s |", r.Method, r.Pattern, access(r), handlerName(r), fieldsOf)
	}
	line("")
	return b.String()
}
