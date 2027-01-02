package web

import (
	"net/url"
	"strings"
	"testing"

	"provaset/internal/console/core"
	"provaset/internal/console/demo"
	"provaset/internal/model"
	"provaset/internal/policy"
)

// The switch for real tests that touch: who sees it, what it refuses, and that it can be taken
// back without a password.
func TestTouchSwitch(t *testing.T) {
	const page = "/settings/content"
	v := visit(t, demo.Options{}, "l.costa")
	a := v.get(page).has(t, 200, "Real tests", "Tests that touch", "On, 12 tests")
	a.hasNot(t, "Switch on tests that touch")
	v.get(page+"/tests/new").has(t, 403)
	v.checkPage(a)
	in := func(at, name, reason, until string) url.Values {
		return url.Values{"at": {at}, "name": {name}, "reason": {reason}, "until": {until}}
	}
	v.post(page+"/tests/new", in("tag", "web", "A lab", "")).has(t, 403)
	v.as("j.hale") // an operator
	v.post(page+"/tests/new", in("tag", "web", "A lab", "")).has(t, 403)

	v.as("m.okafor")
	v.checkPage(v.get(page).has(t, 200, "Switch on tests that touch"))
	v.checkPage(v.get(page+"/tests/new").has(t, 200, "Switch on tests that touch"))
	for _, c := range []struct {
		form url.Values
		want string
	}{
		{in("tag", "", "A lab", ""), "Name a tag or a network"},
		{in("tag", "web", "", ""), "Say why"},
		{in("network", "10.1.0.300/16", "A lab", ""), "This is no network"},
		{in("tag", "web", "A lab", "2020-01-01"), "This day is over"},
	} {
		x := v.post(page+"/tests/new", c.form).has(t, 400, "Nothing was switched on.", c.want)
		v.checkPage(x)
	}
	v.post(page+"/tests/new", in("tag", "web", "A lab", "")).has(t, 200, "Tests that touch are on", "Tag web", "A lab")
	v.post(page+"/tests/new", in("network", "10.1.2.3/16", "A lab", "2030-01-31")).has(t, 200, "Network 10.1.0.0/16", "Until 31 January 2030")
	a = v.post(page+"/tests/off", url.Values{"at": {"tag:web"}}).has(t, 200, "Tests that touch are off. Tag web", "Network 10.1.0.0/16")
	if strings.Contains(a.Body, `value="tag:web"`) {
		t.Error("the rule is still there")
	}
	v.as("l.costa")
	v.get(page).has(t, 200, "Network 10.1.0.0/16").hasNot(t, "Switch off")

	// Somebody has switched the other kind off for everything, through the API.
	v.as("j.hale")
	v.get(page).has(t, 200, "whether a door is openOn")
	services := demo.Services(v.w)
	admin := visit(t, demo.Options{}, "m.okafor").who
	if _, err := services.Scans.SetTestRules(t.Context(), admin, []policy.Rule{{At: policy.Organisation, Set: map[policy.Function]bool{policy.TestsAsk: false}, Reason: "A week of maintenance"}}); err != nil {
		t.Fatal(err)
	}
	v.get(page).has(t, 200, "whether a door is openOff", "Everywhere", "Asks: Off", "A week of maintenance")
}

// Somebody who reads "On" for content without a test believes that his machines are tested.
func TestHowManyTestsAsk(t *testing.T) {
	status := func(active bool, tests *model.TestsInfo) core.ContentStatus {
		return core.ContentStatus{Active: active, Info: model.ContentInfo{Tests: tests}}
	}
	for _, c := range []struct {
		status core.ContentStatus
		on     bool
		want   string
	}{
		{status(true, &model.TestsInfo{Loaded: 3, Added: 9}), true, "On, 12 tests"},
		{status(true, &model.TestsInfo{Added: 1}), true, "On, 1 test"},
		{status(true, &model.TestsInfo{Loaded: 3}), false, "Off"},
		{status(true, nil), true, "None in this content yet"},
		{status(true, &model.TestsInfo{Skipped: []model.SkippedDetection{{ID: "x"}}}), true, "None in this content yet"},
		{status(true, &model.TestsInfo{Problems: []string{"the signature does not fit"}}), true, "None, the file with them cannot be used"},
		{status(false, nil), true, "None, there is no content yet"},
	} {
		if got := asksWords(c.status, c.on); got != c.want {
			t.Errorf("%+v, %v: %q, want %q", c.status.Info.Tests, c.on, got, c.want)
		}
	}
}
