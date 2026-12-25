package model_test

import (
	"encoding/json"
	"slices"
	"testing"

	"provaset/internal/model"
	"provaset/schema"
)

// The lists of the fact instances stand in Go and in the schema.
func TestInstanceListsMatchSchema(t *testing.T) {
	var doc struct {
		Defs map[string]json.RawMessage `json:"$defs"`
	}
	if err := json.Unmarshal(schema.Facts, &doc); err != nil {
		t.Fatal(err)
	}
	var names struct{ Enum []string }
	if err := json.Unmarshal(doc.Defs["program_name"], &names); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(names.Enum, model.ProgramNames()) {
		t.Errorf("programs: schema %v, Go %v", names.Enum, model.ProgramNames())
	}
	var instance struct {
		Properties struct {
			Start struct{ Enum []string }
		}
	}
	if err := json.Unmarshal(doc.Defs["instance"], &instance); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(instance.Properties.Start.Enum, model.StartKinds()) {
		t.Errorf("kinds: schema %v, Go %v", instance.Properties.Start.Enum, model.StartKinds())
	}
	check := func(i model.Instance) error {
		doc, err := json.Marshal(&model.Facts{Instances: map[string][]model.Instance{"sshd": {i}}})
		if err != nil {
			t.Fatal(err)
		}
		return schema.Validate(schema.FactsID, doc)
	}
	for _, part := range append(model.InstanceParts(), model.InstanceSetting("macs"), model.InstanceSetting("*/vfs objects")) {
		if err := check(model.Instance{Start: "process", Unknown: []model.UnknownFact{{Path: part, Reason: "x"}}}); err != nil {
			t.Errorf("%s: %v", part, err)
		}
	}
	for _, part := range []string{"arguments", "settings#", "start"} {
		if err := check(model.Instance{Start: "process", Unknown: []model.UnknownFact{{Path: part, Reason: "x"}}}); err == nil {
			t.Errorf("%s is accepted", part)
		}
	}
}

// In use is a question with three answers.
func TestInstanceInUse(t *testing.T) {
	yes, no := model.Bool(true), model.Bool(false)
	for _, c := range []struct{ enabled, running, want *bool }{
		{yes, yes, yes}, {yes, no, yes}, {no, yes, yes}, {no, no, no},
		{nil, yes, yes}, {yes, nil, yes}, {nil, no, nil}, {no, nil, nil}, {nil, nil, nil},
	} {
		i := model.Instance{Enabled: c.enabled, Running: c.running}
		got := i.InUse()
		if (got == nil) != (c.want == nil) || got != nil && *got != *c.want {
			t.Errorf("%v %v: %v, want %v", c.enabled, c.running, got, c.want)
		}
	}
	for _, part := range model.InstanceParts() {
		i := model.Instance{Unknown: []model.UnknownFact{{Path: part, Reason: "why"}}}
		start := part == "args" || part == "environment" || part == "config" || part == "exe"
		if got := i.NotUnderstood() != ""; got != start {
			t.Errorf("an instance with unknown %s: not understood = %v", part, got)
		}
	}
	if !model.UnknownCovers("instances.sshd", "instances.sshd.complete") ||
		model.UnknownCovers("instances.sshd.complete", "instances.sshd") || model.UnknownCovers("instances.sshd", "instances.smbd.complete") {
		t.Error("a list that is not known covers its completeness, and nothing else")
	}
}
