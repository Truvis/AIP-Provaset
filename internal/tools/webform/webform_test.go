package webform

import (
	"net/url"
	"reflect"
	"strings"
	"testing"
)

const page = `<main><h1>Add &lt;it&gt;</h1><svg><title>no</title></svg>
<form action="/find"><input name="q" value="a &amp; b"></form>
<form class="x" action="/machines/1" method="post" enctype="multipart/form-data" novalidate>
<input type="hidden" name="id" value="7"><input type="text" name="name" value="web &#34;1&#34;"><input type="checkbox" name="on" value="1" checked><input type="checkbox" name="off" value="1">
<input type="radio" name="kind" value="a"><input type="radio" name="kind" value="b" checked><input type="file" name="list"><input type="password" name="pw">
<select name="one"><option value="">None</option><option value="k1">Key</option></select><select name="two"><option>x</option><option selected>y</option></select><select name="many" multiple><option value="z">z</option></select>
<textarea name="note">
first
second &lt;b&gt;</textarea>
<button type="button" name="copy" value="x">Copy</button><button type="submit" name="do" value="save"><b>Save</b> it</button><button formaction="/machines/1/delete">Delete</button></form></main>`

func TestParse(t *testing.T) {
	forms := Parse(page)
	if len(forms) != 2 || forms[0].Method != "GET" || forms[0].Values.Get("q") != "a & b" || forms[0].Multipart {
		t.Fatalf("%+v", forms)
	}
	f, ok := Find(page, "/machines/1/delete")
	if !ok || f.Action != "/machines/1" || f.Method != "POST" || !f.Multipart {
		t.Fatalf("%+v", f)
	}
	want := url.Values{"id": {"7"}, "name": {`web "1"`}, "on": {"1"}, "kind": {"b"}, "pw": {""}, "one": {""}, "two": {"y"}, "note": {"first\nsecond <b>"}}
	if !reflect.DeepEqual(f.Values, want) {
		t.Errorf("got  %v\nwant %v", f.Values, want)
	}
	if len(f.Buttons) != 2 || f.Buttons[0] != (Button{"do", "save", "", "Save it", ""}) || f.Buttons[1].Action != "/machines/1/delete" {
		t.Errorf("%+v", f.Buttons)
	}
	if err := f.Fill(url.Values{"kind": {"a"}, "off": {"1"}, "on": {}, "do": {"save"}, "one": {"k1"}}); err != nil {
		t.Fatal(err)
	}
	if f.Values.Get("kind") != "a" || f.Values.Has("on") || f.Values.Get("off") != "1" || f.Values.Get("do") != "save" || f.Values.Get("name") != `web "1"` {
		t.Errorf("%v", f.Values)
	}
	g, _ := Find(page, "/machines/1")
	if g.Press("/machines/1"); g.Values.Get("do") != "save" {
		t.Errorf("the Enter key sends %v", g.Values)
	}
	g, _ = Find(page, "/machines/1/delete")
	if g.Press("/machines/1/delete"); g.Values.Has("do") {
		t.Errorf("another button sends %v", g.Values)
	}
	for _, wrong := range []url.Values{{"nome": {"x"}}, {"kind": {"c"}}, {"do": {"drop"}}, {"copy": {"x"}}} {
		if err := f.Fill(wrong); err == nil {
			t.Errorf("%v is accepted", wrong)
		}
	}
	if _, ok := Find(page, "/find"); ok {
		t.Error("a search is no form that changes something")
	}
	if text := Text(page); !strings.HasPrefix(text, "Add <it>") || strings.Contains(text, "title") {
		t.Errorf("%q", text)
	}
}
