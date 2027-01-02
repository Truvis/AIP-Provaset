package engine

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"provaset/internal/console/core"
	"provaset/internal/model"
	"provaset/internal/scan"
)

// TestSources: the table on the page of a machine names what the detections
// ask for on that machine, and what could not be read stands first.
func TestSources(t *testing.T) {
	var dets []*model.Detection
	files, _ := filepath.Glob("../../../content/detections/*.json")
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var d model.Detection
		if err := json.Unmarshal(data, &d); err != nil {
			t.Fatal(err)
		}
		dets = append(dets, &d)
	}
	root, _ := filepath.Abs("../../collect/testdata/rootfs/debian12")
	facts, err := scan.Facts(t.Context(), "rootfs://"+root, dets, scan.Options{})
	if err != nil {
		t.Fatal(err)
	}
	list := sourcesOf(dets, facts, false)
	find := func(fact string) core.AccessSource {
		i := slices.IndexFunc(list, func(x core.AccessSource) bool { return x.Fact == fact })
		if i < 0 {
			t.Fatalf("no line for %s: %+v", fact, list)
		}
		return list[i]
	}
	if x := find("os"); !x.Read || !x.All || x.Value != facts.OS.PrettyName {
		t.Errorf("%+v", x)
	}
	if x := find("pkg"); !x.Read || !x.All || x.N != len(facts.Pkg) || x.N == 0 {
		t.Errorf("%+v", x)
	}
	if x := find("sshd"); !x.Read || x.N != len(facts.SSHD) || !slices.Contains(x.Detections, "CVE-2024-6387") {
		t.Errorf("%+v", x)
	}
	if x := find("listeners"); x.Read || x.Reason == "" || x.N != 0 { // nothing runs on a mounted file system
		t.Errorf("%+v", x)
	}
	if list[0].Read || !list[len(list)-1].Read {
		t.Errorf("what is missing does not come first: %+v", list)
	}
	// Nginx is not installed: its detection asks for nothing here.
	if slices.ContainsFunc(list, func(x core.AccessSource) bool { return x.Fact == "nginx" }) && facts.Pkg["nginx"].Version == "" {
		t.Errorf("%+v", list)
	}
}

// The open ports stand in the result of every machine that runs, also when no detection asks
// for them, with the number of those whose program this account is not told.
func TestSourcesOfPorts(t *testing.T) {
	facts := &model.Facts{OS: &model.OSFact{ID: "debian"}, Pkg: map[string]model.PkgFact{"x": {}}, Listeners: []model.Listener{{Proto: "tcp", Port: 22}, {Proto: "tcp", Port: 80, Process: "nginx"}, {Proto: "tcp", Port: 3306}}}
	at := func() int {
		return slices.IndexFunc(sourcesOf(nil, facts, false), func(x core.AccessSource) bool { return x.Fact == model.FactListeners })
	}
	if i := at(); i < 0 {
		t.Fatal("no line about the ports")
	} else if x := sourcesOf(nil, facts, false)[i]; !x.Read || x.N != 3 || x.Hidden != 2 {
		t.Errorf("%+v", x)
	}
	if facts.Listeners = nil; at() >= 0 {
		t.Error("nobody has read the ports, and there is a line about them")
	}
}
