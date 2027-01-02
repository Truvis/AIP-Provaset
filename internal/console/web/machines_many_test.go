package web

import (
	"fmt"
	"html"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"provaset/internal/console/core"
	"provaset/internal/console/demo"
)

// All machines of a filter get an owner in one go, also one that nobody has used yet, and the
// list comes back with its filter.
func TestChangeAllOfAList(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Large}, "j.hale")
	query := core.MachineQuery{Systems: []string{"Debian 12"}}
	all := v.allMachines(query)
	if len(all) <= 2*core.MachinePageSize {
		t.Fatalf("only %d machines", len(all))
	}
	list := v.get("/machines?sys="+url.QueryEscape("=Debian 12")).has(t, 200, "Edit all "+num(len(all)))
	page := v.get(list.href(t, "/machines/change?all=yes")).has(t, 200, "Edit "+num(len(all))+" machines", fmt.Sprintf("%d more", len(all)-machineNamed), "Scan now", "Take the owner away")
	v.checkPage(page)
	form := fieldsOn(page, "/machines/change")
	if len(form["machine"]) != 0 || form.Get("expect") != itoa(len(all)) {
		t.Errorf("the form carries %v", form)
	}
	back := v.post("/machines/change", with(form, "mowner", "Night shift")).has(t, 200, num(len(all))+" machines changed", "Debian 12")
	if !strings.Contains(back.Path, "sys=%3DDebian+12") {
		t.Errorf("the list came back as %s", back.Path)
	}
	for _, m := range v.allMachines(query) {
		if m.Owner != "Night shift" {
			t.Errorf("%s belongs to %q", m.Name, m.Owner)
		}
	}
	// Chosen one by one, the list comes back with its filter too.
	one := v.get("/machines/change?machine="+all[0].ID+"&list="+url.QueryEscape("sys==Debian 12")).has(t, 200, "Edit 1 machine")
	one.href(t, "/machines?sys=")
	v.post("/machines/change", with(fieldsOn(one, "/machines/change"), "mowner", "Web")).has(t, 200, "1 machine changed", "Debian 12")
	v.get("/machines/change?all=yes&list=nonsense%3D1").has(t, 400)
}

// Somebody adds machines that fit while the form is open: nothing happens to what nobody has
// seen, and the form asks again with the new number.
func TestMoreMachinesThanThePageNamed(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Usual}, "j.hale")
	opened := fieldsOn(v.get("/machines/change?tag=database").has(t, 200, "Edit "), "/machines/change")
	v.post("/machines", url.Values{"kind": {"linux"}, "addr": {"10.30.0.77"}, "mname": {"db-new"}, "mtags": {"database"}})
	a := v.post("/machines/change", with(opened, "scans", "off")).has(t, 409, "Nothing was done.", "this page has named "+opened.Get("expect"), "db-new")
	v.checkPage(a)
	v.get("/machines").hasNot(t, "paused")
	again := fieldsOn(a, "/machines/change")
	v.post("/machines/change", with(again, "scans", "off")).has(t, 200, again.Get("expect")+" machines changed")
	// The way out for scans that are too old is a button that scans.
	v.post("/machines/change", with(fieldsOn(v.get("/machines/change?tag=web"), "/machines/change"), "do", "scan")).has(t, 200, "has begun.")
}

// Who comes from a machine finds it: it stands first on the page of the vulnerability, and open,
// however many others have the same.
func TestVulnerabilityFromAMachine(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Large}, "j.hale")
	hosts := regexp.MustCompile(`(?s)<ul class="hosts">.*?<b>([^<]*)</b>`)
	for _, name := range []string{"k8s-node-a-23", "edge-node-19"} {
		id := machineOf(name)
		for _, row := range regexp.MustCompile(`class="row" href="(/vulnerabilities/[^"]+)"`).FindAllStringSubmatch(v.get(machineHref(id)).Body, -1) {
			to := html.UnescapeString(row[1])
			if !strings.Contains(to, "machine="+id) {
				t.Errorf("%s: the link loses the machine: %s", name, to)
			}
			a := v.get(to)
			v.checkPage(a)
			m := hosts.FindStringSubmatch(a.Body)
			if m == nil {
				continue // it is the only one
			}
			if a.has(t, 200, name+" and ", " more machine"); m[1] != name {
				t.Errorf("%s: the page begins with %s", name, m[1])
			}
			if first, _, _ := strings.Cut(a.Body[strings.Index(a.Body, `<ul class="hosts">`):], "<summary>"); !strings.Contains(first, "<details open>") {
				t.Errorf("%s: what was read there is closed", name)
			}
			// The CVEs can be filtered, and the machine stays.
			for _, next := range regexp.MustCompile(`href="([^"]*ans=[^"]*)"`).FindAllStringSubmatch(a.Body, -1) {
				if !strings.Contains(next[1], "machine="+id) {
					t.Errorf("%s: a filter loses the machine: %s", name, next[1])
				}
			}
		}
	}
	v.get(opensshPage()+"?machine=x").has(t, 400)
	v.get(opensshPage()+"?machine="+core.NewID()).has(t, 200) // one that has it not any more
}
