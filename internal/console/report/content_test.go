package report

import (
	"context"
	"testing"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// quickContent is the content of the console, which has a detection at hand. Its page of a flaw
// reads the version data of every system.
type quickContent struct {
	core.Content
	pages int
}

func (c *quickContent) Status(context.Context, core.Principal) (core.ContentStatus, error) {
	return core.ContentStatus{Active: true}, nil
}

func (c *quickContent) Detection(context.Context, core.Principal, string) (core.DetectionDetail, error) {
	c.pages++
	return core.DetectionDetail{}, nil
}

func (c *quickContent) ActiveDetection(id string) *model.Detection {
	if id == "CVE-2024-6387" {
		return &model.Detection{ID: id}
	}
	return nil
}

func (c *quickContent) Asking(string) []string { return nil }

// The preview of a report took two seconds on four machines, because it opened the page of each
// flaw for the one thing that it needs of it.
func TestAReportOpensNoPageOfAFlaw(t *testing.T) {
	c := &quickContent{}
	state, err := (&Service{content: c}).readContent(context.Background(), true)
	if err != nil {
		t.Fatal(err)
	}
	if state.detail("CVE-2024-6387") == nil || state.detail("CVE-2026-1") != nil || c.pages != 0 {
		t.Errorf("%d pages were opened", c.pages)
	}
}
