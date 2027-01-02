// Package webform reads the pages of the console as a browser does: the forms
// with the values that they would send, and the text that a person sees. The
// tests that use a running console work with it, so they send what a page
// offers and nothing that only the test knows.
//
// It reads the pages of this console, which html/template has written: every
// attribute has quotes and every element is closed. It is no parser for other
// pages.
package webform

import (
	"fmt"
	"html"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// Form is a form of a page.
type Form struct {
	Action    string
	Method    string // "GET" or "POST"
	Multipart bool
	// Values are what a browser sends when nobody touches the form, without a
	// button.
	Values url.Values
	// Names has every field, also boxes that are not ticked and files. A field
	// with a list of choices has them.
	Names   map[string][]string
	Buttons []Button
}

// Button sends a form. Method is set for one that has its own.
type Button struct{ Name, Value, Action, Text, Method string }

var (
	formRow  = regexp.MustCompile(`(?s)<form\b([^>]*)>(.*?)</form>`)
	control  = regexp.MustCompile(`(?s)<input\b([^>]*)>|<select\b([^>]*)>(.*?)</select>|<textarea\b([^>]*)>(.*?)</textarea>|<button\b([^>]*)>(.*?)</button>`)
	option   = regexp.MustCompile(`(?s)<option\b([^>]*)>([^<]*)`)
	attrText = regexp.MustCompile(`([a-zA-Z-]+)(?:="([^"]*)")?`)
	noText   = regexp.MustCompile(`(?s)<svg\b.*?</svg>|<script\b.*?</script>|<[^>]*>`)
	space    = regexp.MustCompile(`\s+`)
)

func attributes(tag string) map[string]string {
	out := map[string]string{}
	for _, m := range attrText.FindAllStringSubmatch(tag, -1) {
		out[strings.ToLower(m[1])] = html.UnescapeString(m[2])
	}
	return out
}

// Parse returns the forms of a page, in their order.
func Parse(page string) []Form {
	var out []Form
	for _, m := range formRow.FindAllStringSubmatch(page, -1) {
		a := attributes(m[1])
		f := Form{Action: a["action"], Method: strings.ToUpper(a["method"]), Multipart: a["enctype"] == "multipart/form-data", Values: url.Values{}, Names: map[string][]string{}}
		if f.Method == "" {
			f.Method = "GET"
		}
		for _, c := range control.FindAllStringSubmatch(m[2], -1) {
			switch {
			case strings.HasPrefix(c[0], "<input"):
				f.input(attributes(c[1]))
			case strings.HasPrefix(c[0], "<select"):
				f.choice(attributes(c[2]), c[3])
			case strings.HasPrefix(c[0], "<textarea"):
				if t := attributes(c[4]); t["name"] != "" {
					f.Names[t["name"]] = nil
					f.Values.Add(t["name"], strings.TrimPrefix(html.UnescapeString(c[5]), "\n"))
				}
			default:
				if b := attributes(c[6]); b["type"] != "button" {
					f.Buttons = append(f.Buttons, Button{b["name"], b["value"], b["formaction"], Text(c[7]), strings.ToUpper(b["formmethod"])})
				}
			}
		}
		out = append(out, f)
	}
	return out
}

func (f *Form) input(a map[string]string) {
	name := a["name"]
	if name == "" {
		return
	}
	_, ticked := a["checked"]
	switch a["type"] {
	case "submit", "button", "image", "reset":
	case "checkbox", "radio":
		value, has := a["value"]
		if !has {
			value = "on"
		}
		f.Names[name] = append(f.Names[name], value)
		if ticked {
			f.Values.Add(name, value)
		}
	case "file":
		f.Names[name] = nil
	default:
		f.Names[name] = nil
		f.Values.Add(name, a["value"])
	}
}

func (f *Form) choice(a map[string]string, options string) {
	name := a["name"]
	if name == "" {
		return
	}
	_, many := a["multiple"]
	first, chosen := "", false
	for i, m := range option.FindAllStringSubmatch(options, -1) {
		o := attributes(m[1])
		value, has := o["value"]
		if !has {
			value = strings.TrimSpace(html.UnescapeString(m[2]))
		}
		if i == 0 {
			first = value
		}
		f.Names[name] = append(f.Names[name], value)
		if _, on := o["selected"]; on {
			chosen = true
			f.Values.Add(name, value)
		}
	}
	if !chosen && !many {
		f.Values.Add(name, first)
	}
}

// Find returns the first form of a page that changes something at an address.
func Find(page, action string) (Form, bool) {
	for _, f := range Parse(page) {
		if f.Sends(action) {
			return f, true
		}
	}
	return Form{}, false
}

// Fill types into a form. A field that the form does not have is an error, and
// so is a choice that it does not offer. The name of a button counts as a
// field: a browser sends the one that was pressed.
func (f *Form) Fill(values url.Values) error {
	for name, v := range values {
		choices, field := f.Names[name]
		if !field && !slices.ContainsFunc(f.Buttons, func(b Button) bool { return b.Name == name && slices.Contains(v, b.Value) }) {
			return fmt.Errorf("the form %s has no field %q. It has %s", f.Action, name, f.names())
		}
		for _, x := range v {
			if len(choices) > 0 && !slices.Contains(choices, x) {
				return fmt.Errorf("the field %q of the form %s does not offer %q but %q", name, f.Action, x, choices)
			}
		}
		if len(v) == 0 {
			delete(f.Values, name)
			continue
		}
		f.Values[name] = v
	}
	return nil
}

// Press sends the first button for an address along, as the Enter key does,
// unless Fill has named one already.
func (f *Form) Press(action string) {
	if slices.ContainsFunc(f.Buttons, func(b Button) bool {
		return b.Name != "" && f.Values.Has(b.Name) && slices.Contains(f.Values[b.Name], b.Value)
	}) {
		return
	}
	for _, b := range f.Buttons {
		if to := b.Action; to == action || to == "" && f.Action == action {
			if b.Name != "" {
				f.Values.Add(b.Name, b.Value)
			}
			return
		}
	}
}

func (f *Form) names() string {
	var out []string
	for name := range f.Names {
		out = append(out, name)
	}
	for _, b := range f.Buttons {
		if b.Name != "" {
			out = append(out, b.Name+"="+b.Value)
		}
	}
	slices.Sort(out)
	return strings.Join(out, ", ")
}

// Text is what a person reads on a page.
func Text(page string) string {
	return strings.TrimSpace(space.ReplaceAllString(html.UnescapeString(noText.ReplaceAllString(page, " ")), " "))
}

// Sends says whether the form changes something at an address, itself or with
// one of its buttons.
func (f Form) Sends(action string) bool {
	return f.Method == "POST" && (f.Action == action || slices.ContainsFunc(f.Buttons, func(b Button) bool { return b.Action == action && b.Method != "GET" })) ||
		slices.ContainsFunc(f.Buttons, func(b Button) bool { return b.Action == action && b.Method == "POST" })
}
