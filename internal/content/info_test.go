package content

import (
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"provaset/internal/model"
	"provaset/schema"
)

func TestVerificationSentinels(t *testing.T) {
	all := []error{
		ErrMissingSignature, ErrUnknownKey, ErrBadSignature, ErrInvalidIndex,
		ErrRollback, ErrEngineTooOld, ErrExpired, ErrTooLarge, ErrNoTrustedKeys,
	}
	for i, e := range all {
		wrapped := fmt.Errorf("pull %s: %w: detail", "https://example.com/content", e)
		if !errors.Is(wrapped, ErrVerification) {
			t.Errorf("%v does not match ErrVerification", e)
		}
		if !errors.Is(wrapped, e) {
			t.Errorf("%v does not match itself when wrapped", e)
		}
		for j, other := range all {
			if i != j && errors.Is(wrapped, other) {
				t.Errorf("%v matches %v", e, other)
			}
		}
	}
	if errors.Is(ErrNoContent, ErrVerification) {
		t.Error("ErrNoContent must not be a verification failure")
	}
	if errors.Is(model.ErrNotImplemented, ErrVerification) || errors.Is(errors.New("x"), ErrVerification) {
		t.Error("unrelated errors match ErrVerification")
	}
}

func TestSetInfo(t *testing.T) {
	generated := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	s := &Set{
		Index: &model.Index{
			SchemaVersion: model.SchemaVersion, ContentVersion: 42,
			GeneratedAt: generated, ExpiresAt: generated.Add(14 * 24 * time.Hour), MinEngine: "0.1.0",
		},
		Detections: []*model.Detection{{ID: "CVE-2024-47176"}, {ID: "PROVASET-TEST-0001"}},
		Skipped:    []model.SkippedDetection{{ID: "PROVASET-TEST-0009", Path: "detections/PROVASET-TEST-0009.json", Reason: "sha256 mismatch"}},
		Source:     "https://example.com/content", KeyID: "dev-1", Verified: true,
	}
	info := s.Info(generated.Add(90 * time.Minute))
	if info.ContentVersion != 42 || !info.Verified || info.Stale || info.KeyID != "dev-1" || info.DetectionsLoaded != 2 {
		t.Errorf("info: %+v", info)
	}
	if info.AgeSeconds == nil || *info.AgeSeconds != 5400 {
		t.Errorf("age: %v", info.AgeSeconds)
	}
	if len(info.DetectionsSkipped) != 1 || info.DetectionsSkipped[0].Reason != "sha256 mismatch" {
		t.Errorf("skipped: %+v", info.DetectionsSkipped)
	}
	// The block must fit the report schema as it is.
	raw, _ := json.Marshal(info)
	if err := schema.Validate(schema.ReportID+"#/$defs/content", raw); err != nil {
		t.Errorf("content info does not match the report schema: %v\n%s", err, raw)
	}
	// A clock that runs behind the content must not produce a negative age.
	if early := s.Info(generated.Add(-time.Hour)); early.AgeSeconds == nil || *early.AgeSeconds != 0 {
		t.Errorf("negative age not clamped: %v", early.AgeSeconds)
	}

	// Unsigned development directory: no index, nothing skipped.
	dev := &Set{Detections: []*model.Detection{{ID: "PROVASET-TEST-0001"}}, Source: "./content"}
	info = dev.Info(generated)
	if info.ContentVersion != 0 || info.Verified || info.AgeSeconds != nil || info.DetectionsSkipped == nil {
		t.Errorf("unsigned info: %+v", info)
	}
	raw, _ = json.Marshal(info)
	if err := schema.Validate(schema.ReportID+"#/$defs/content", raw); err != nil {
		t.Errorf("unsigned content info does not match the report schema: %v\n%s", err, raw)
	}
}
