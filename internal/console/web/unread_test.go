package web

import (
	"strings"
	"testing"

	"provaset/internal/console/demo"
	"provaset/internal/model"
)

func TestAnOldAutomaticPartIsLate(t *testing.T) {
	a := &model.AddedInfo{Status: model.BundleCurrent, DetectionsLoaded: 3, GeneratedAt: demo.Now.AddDate(0, 0, -20), ExpiresAt: demo.Now.AddDate(0, 0, 1)}
	if p, ok := automaticRow(demo.Now, a); !ok || p.Bad || strings.Contains(p.Sub, "Good until") {
		t.Errorf("%+v", p)
	}
	a.ExpiresAt = demo.Now.AddDate(0, 0, -6)
	if p, _ := automaticRow(demo.Now, a); !p.Bad || !strings.HasPrefix(p.Sub, "Good until ") || !strings.HasSuffix(p.Sub, "nothing newer came.") || p.Value != "3" {
		t.Errorf("%+v", p)
	}
	a.Status, a.Reason = model.BundleLastGood, "the source does not answer"
	if p, _ := automaticRow(demo.Now, a); !p.Bad || !strings.HasSuffix(p.Sub, "The source does not answer") {
		t.Errorf("%+v", p)
	}
}
