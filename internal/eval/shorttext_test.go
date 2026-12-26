package eval

import (
	"strings"
	"testing"

	"provaset/internal/model"
)

func TestShortTexts(t *testing.T) {
	good := func() *model.Detection {
		return &model.Detection{Exposure: &model.Condition{Met: "It is on.", NotMet: "It is off."},
			Mitigations: []model.Mitigation{{ID: "m1", Condition: model.Condition{Met: "Mode is safe.", NotMet: "Mode is not safe."}, Setting: "mode safe", File: "/etc/x.conf", SideEffect: "It is slower."}}}
	}
	for name, tt := range map[string]struct {
		change func(d *model.Detection)
		path   string
		sev    model.IssueSeverity
		word   string
	}{
		"as it should be":        {func(*model.Detection) {}, "", "", ""},
		"none at all":            {func(d *model.Detection) { d.Exposure, d.Mitigations = nil, nil }, "", "", ""},
		"120 characters":         {func(d *model.Detection) { d.Exposure.Met = strings.Repeat("ä", 119) + "." }, "", "", ""},
		"121 characters":         {func(d *model.Detection) { d.Exposure.Met = strings.Repeat("ä", 120) + "." }, "/exposure/met", model.SeverityError, "121 characters"},
		"no full stop":           {func(d *model.Detection) { d.Exposure.NotMet = "It is off" }, "/exposure/not_met", model.SeverityError, "full stop"},
		"two lines":              {func(d *model.Detection) { d.Mitigations[0].Met = "Mode\nis safe." }, "/mitigations/0/met", model.SeverityError, "one plain line"},
		"space around it":        {func(d *model.Detection) { d.Mitigations[0].Setting = "mode safe " }, "/mitigations/0/setting", model.SeverityError, "one plain line"},
		"text that turns around": {func(d *model.Detection) { d.Mitigations[0].Setting = "mode \u202esafe" }, "/mitigations/0/setting", model.SeverityError, "one plain line"},
		"the same twice":         {func(d *model.Detection) { d.Exposure.NotMet = d.Exposure.Met }, "/exposure/not_met", model.SeverityError, "say the same"},
		"half a pair":            {func(d *model.Detection) { d.Exposure.NotMet = "" }, "/exposure", model.SeverityWarning, "belong together"},
		"half a pair, the other": {func(d *model.Detection) { d.Mitigations[0].Met = "" }, "/mitigations/0", model.SeverityWarning, "belong together"},
		"a cost without a cause": {func(d *model.Detection) { d.Mitigations[0].Setting = "" }, "/mitigations/0", model.SeverityError, "there is none"},
		"no sentence as a cost":  {func(d *model.Detection) { d.Mitigations[0].SideEffect = "slower" }, "/mitigations/0/side_effect", model.SeverityError, "full stop"},
	} {
		d := good()
		tt.change(d)
		got := lintShortTexts(d)
		if tt.word == "" {
			if len(got) != 0 {
				t.Errorf("%s: %v", name, got)
			}
			continue
		}
		if len(got) != 1 || got[0].Path != tt.path || got[0].Severity != tt.sev || got[0].Code != model.IssueShortText || !strings.Contains(got[0].Message, tt.word) {
			t.Errorf("%s: %v", name, got)
		}
	}
}
