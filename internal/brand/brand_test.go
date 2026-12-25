package brand

import (
	"runtime/debug"
	"strings"
	"testing"

	"provaset/internal/model"
)

func TestStrings(t *testing.T) {
	if Name != "Provaset" {
		t.Errorf("Name is %q", Name)
	}
	if Version != model.EngineVersion {
		t.Errorf("the console says version %s and the scanner %s, but they are one binary", Version, model.EngineVersion)
	}
	if got := Full(); got != "Provaset "+Version {
		t.Errorf("Full() = %q", got)
	}
	if got := UserAgent(); got != "Provaset/"+Version || strings.ContainsAny(got, " \t") {
		t.Errorf("UserAgent() = %q", got)
	}
	if !strings.HasPrefix(Build(), Version) {
		t.Errorf("Build() = %q", Build())
	}
}

func TestDescribe(t *testing.T) {
	const rev = "4de10b8f1c2a99887766554433221100aabbccdd"
	for _, tc := range []struct {
		name     string
		settings []debug.BuildSetting
		want     string
	}{
		{"nothing recorded", nil, Version},
		{"clean", []debug.BuildSetting{{Key: "vcs.revision", Value: rev}, {Key: "vcs.modified", Value: "false"}}, Version + " (4de10b8f1c2a)"},
		{"modified", []debug.BuildSetting{{Key: "vcs.modified", Value: "true"}, {Key: "vcs.revision", Value: rev}}, Version + " (4de10b8f1c2a, modified)"},
		{"short revision", []debug.BuildSetting{{Key: "vcs.revision", Value: "abc"}}, Version + " (abc)"},
	} {
		if got := describe(tc.settings); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}
