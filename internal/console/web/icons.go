package web

import (
	"bytes"
	"fmt"
	"html/template"
	"io/fs"
	"regexp"
)

// icons are the drawings of static/icons/all.svg, which is the file of the
// design. A page carries the symbols that it uses and points to them, so an
// icon in a table of 500 rows is a few bytes.
//
// Each icon is a partial: {{template "i-again"}}, or {{template "i-flag" "late"}}
// with a class. A name that no icon has stops the console at start. For a name
// that is known only while the page is made there is {{template "icon" .Mark}}.
type icons map[string][]byte

var symbols = regexp.MustCompile(`(?s)<symbol id="i-([\w-]+)" viewBox="0 0 16 16">.*?</symbol>`)

func loadIcons(files fs.FS) (icons, error) {
	data, err := fs.ReadFile(files, "static/icons/all.svg")
	if err != nil {
		return nil, err
	}
	out := icons{}
	for _, m := range symbols.FindAllSubmatch(data, -1) {
		out[string(m[1])] = m[0]
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("static/icons/all.svg has no symbol")
	}
	return out, nil
}

// define adds a partial for each icon.
func (x icons) define(t *template.Template) error {
	for name := range x {
		if _, err := t.New("i-" + name).Parse(`<svg class="i{{with .}} {{.}}{{end}}" aria-hidden="true"><use href="#i-` + name + `"/></svg>`); err != nil {
			return err
		}
	}
	return nil
}

// name is the function "iconname": the name of an icon that exists.
func (x icons) name(name string) (string, error) {
	if x[name] == nil {
		return "", fmt.Errorf("there is no icon %q", name)
	}
	return name, nil
}

var (
	usedIcon = regexp.MustCompile(`<use href="#i-([\w-]+)"`)
	noIcons  = []byte(`<g id="icons"></g>`)
)

// fill writes the symbols that a page uses into its empty group. They come from
// the file of the design and hold nothing of the page.
func (x icons) fill(page []byte) []byte {
	i := bytes.Index(page, noIcons)
	if i < 0 {
		return page
	}
	var b bytes.Buffer
	b.Grow(len(page) + 8<<10)
	at := i + len(noIcons) - len("</g>") // the group stays: the script adds to it what comes later
	b.Write(page[:at])
	seen := map[string]bool{}
	for _, m := range usedIcon.FindAllSubmatch(page, -1) {
		if name := string(m[1]); !seen[name] {
			seen[name] = true
			b.Write(x[name])
		}
	}
	b.Write(page[at:])
	return b.Bytes()
}
