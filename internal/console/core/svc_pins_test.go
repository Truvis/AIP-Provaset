package core_test

import (
	"net/url"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

func TestStandardViews(t *testing.T) {
	keys := map[string]bool{}
	for _, v := range core.StandardViews() {
		if keys[v.Key] || v.Key == "" {
			t.Errorf("the key %q", v.Key)
		}
		keys[v.Key] = true
		if err := (core.SavedFilter{Name: v.Name, Page: v.Page, Query: v.Query}).Check(); err != nil {
			t.Errorf("%s: %v", v.Name, err)
		}
	}
	for page, q := range map[core.FilterPage]string{core.FilterActivity: "kind=scan&problems=true&group=machine", core.FilterScans: "kind=scan&state=failed", core.FilterTasks: "who=mine&as=board", core.FilterLogs: "cause=timeout", core.FilterFindings: "group=owner&then=fix&sort=due&columns=a"} {
		if err := (core.SavedFilter{Name: "x", Page: page, Query: q}).Check(); err != nil {
			t.Errorf("%s: %v", page, err)
		}
	}
	for page, q := range map[core.FilterPage]string{core.FilterActivity: "kind=x", core.FilterScans: "x=1", core.FilterTasks: "who=nurse", "x": ""} {
		if err := (core.SavedFilter{Name: "x", Page: page, Query: q}).Check(); err == nil {
			t.Errorf("%s takes %s", page, q)
		}
	}
}

func TestPins(t *testing.T) {
	o := newOffice(t)
	filters := core.NewFilterService(o.store, o.now)
	a := o.owned("a", "")
	flaw := benchFinding("CVE-1", model.VerdictExposed, model.LevelHigh)
	flaw.KEV = true
	o.scanned(a, "x", flaw)
	own, err := filters.Save(bg, viewer, core.SavedFilter{Name: "exposed", Page: core.FilterFindings, Query: "verdict=exposed&group=owner&then=fix&sort=due"})
	no(t, err)
	others, err := filters.Save(bg, operator, core.SavedFilter{Name: "theirs", Page: core.FilterMachines, Query: "owner="})
	no(t, err)
	shared, err := filters.Save(bg, operator, core.SavedFilter{Name: "shared", Page: core.FilterMachines, Query: "owner=", Shared: true})
	no(t, err)
	pins, err := filters.SetPins(bg, viewer, []core.PinRef{{Standard: "used-no-owner"}, {FilterID: own.ID}, {FilterID: shared.ID}, {Standard: "still-there"}})
	no(t, err)
	if len(pins) != 4 || pins[0].Total.N != 1 || pins[1].Total.N != 1 || pins[2].Total.N != 1 || pins[3].Total.N != 0 || pins[1].Name != "exposed" {
		t.Errorf("the pins: %+v", pins)
	}
	u, _ := url.Parse(pins[1].Path)
	if u.Path != "/findings" || u.Query().Get("group") != "owner" || u.Query().Get("then") != "fix" || u.Query().Get("sort") != "due" {
		t.Errorf("the address %s", pins[1].Path)
	}
	// A scan changes the numbers, and time alone does too.
	o.scanned(a, "x")
	if pins, err = filters.Pins(bg, viewer); err != nil || pins[0].Total.N != 0 {
		t.Errorf("after the repair: %+v %v", pins, err)
	}
	if list, err := filters.Pins(bg, operator); err != nil || len(list) != 0 {
		t.Errorf("somebody else has %+v", list)
	}
	nine := make([]core.PinRef, 9)
	for name, bad := range map[string][]core.PinRef{"nine": nine, "a private one": {{FilterID: others.ID}}, "twice": {{Standard: "new"}, {Standard: "new"}}, "unknown": {{Standard: "x"}}, "both": {{Standard: "new", FilterID: own.ID}}, "nothing": {{}}} {
		if _, err := filters.SetPins(bg, viewer, bad); err == nil || core.AsError(err).Code == core.CodeInternal {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A filter that is deleted, or no longer shared, takes its pin along.
	no(t, filters.Delete(bg, viewer, own.ID))
	shared.Shared = false
	_, err = filters.Save(bg, operator, shared)
	no(t, err)
	if pins, err = filters.Pins(bg, viewer); err != nil || len(pins) != 2 {
		t.Errorf("after two filters are gone: %+v %v", pins, err)
	}
	o.wait(time.Minute)
	if _, err = filters.Pins(bg, viewer); err != nil {
		t.Error(err)
	}
}
