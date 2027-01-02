package model_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"provaset/internal/model"
	"provaset/internal/outside/sweep"
	"provaset/schema"
)

func TestADeviceHasAnOSAsWell(t *testing.T) {
	f := &model.Facts{Target: &model.TargetInfo{ID: "fw1", Transport: model.TransportAPI}}
	f.SetDevice(model.DeviceFact{Kind: "virtualisation", Vendor: "VMware", System: "esxi", Version: "8.0.3", Build: "24674464", Read: model.ReadAPI}, "8.0.3-24674464")
	if !f.IsDevice() || f.IsWindows() || f.OS.ID != "esxi" || f.OS.VersionID != "8.0.3-24674464" || f.OS.Family != model.FamilyDevice || f.OS.PrettyName != "VMware esxi 8.0.3" {
		t.Errorf("%+v", f.OS)
	}
	for _, group := range []string{model.FactPkg, model.FactSysctl, model.FactParts} {
		if f.Applies(group) {
			t.Errorf("a device can have %s", group)
		}
	}
	if !slices.Contains(f.Groups(), model.FactDevice) || model.Summarize(f).Device == nil {
		t.Error("the summary does not say that it is a device")
	}
	raw, err := json.Marshal(f)
	if err == nil {
		err = schema.Validate(schema.FactsID, raw)
	}
	if err != nil {
		t.Error(err)
	}
	if (&model.Facts{}).IsDevice() || (*model.Facts)(nil).IsDevice() {
		t.Error("no device is one")
	}
}

// "Nobody knows" and "there are none" are two answers, also in the file.
func TestNobodyLookedIsNotNone(t *testing.T) {
	for _, c := range []struct {
		part model.Part
		want string
	}{
		{model.Part{Kind: model.PartProgram, Name: "teamcity", Version: "2024.12", Found: "file-name"}, `{"kind":"program","name":"teamcity","version":"2024.12","found":"file-name"}`},
		{model.Part{Kind: model.PartProgram, Name: "teamcity", Version: "2024.12", Found: "file-name", Patches: []string{}}, `{"kind":"program","name":"teamcity","version":"2024.12","found":"file-name","patches":[]}`},
		{model.Part{Kind: model.PartNPM, Name: "@scope/name", Why: "the file could not be read", Found: "manifest", Open: model.Bool(false)}, `{"kind":"npm","name":"@scope/name","why":"the file could not be read","found":"manifest","open":false}`},
	} {
		raw, _ := json.Marshal(c.part)
		if string(raw) != c.want {
			t.Errorf("%s, want %s", raw, c.want)
		}
		if err := schema.Validate(schema.FactsID, []byte(`{"parts":[`+string(raw)+`]}`)); err != nil {
			t.Error(err)
		}
		var back model.Part
		if err := json.Unmarshal(raw, &back); err != nil || (back.Patches == nil) != (c.part.Patches == nil) {
			t.Errorf("%s came back as %+v", raw, back)
		}
	}
}

func TestUnknownPathsOfDevicesAndParts(t *testing.T) {
	all, kind, one := model.UnknownParts("", ""), model.UnknownParts(model.PartMaven, ""), model.UnknownParts(model.PartMaven, "org.apache.struts:struts2-core")
	for _, path := range []string{"device", "device.version", "device.hotfixes", all, kind, one, model.UnknownParts(model.PartNPM, "@scope/name")} {
		if !model.ValidUnknownPath(path) {
			t.Errorf("%s is no path", path)
		}
		if err := schema.Validate(schema.FactsID, []byte(`{"unknown":[{"path":"`+path+`","reason":"x"}]}`)); err != nil {
			t.Error(err)
		}
	}
	for _, path := range []string{"device.serial", "parts.gem", "parts.maven.", "parts.maven.a b", "parts.program.~x"} {
		if model.ValidUnknownPath(path) || schema.Validate(schema.FactsID, []byte(`{"unknown":[{"path":"`+path+`","reason":"x"}]}`)) == nil {
			t.Errorf("%s is a path", path)
		}
	}
	for _, c := range []struct {
		listed, want string
		covers       bool
	}{{all, kind, true}, {all, one, true}, {kind, one, true}, {one, kind, false}, {kind, model.UnknownParts(model.PartNPM, "a"), false}, {"device", "device.version", true}, {"device.version", "device.build", false}} {
		if model.UnknownCovers(c.listed, c.want) != c.covers {
			t.Errorf("%s covers %s: want %v", c.listed, c.want, c.covers)
		}
	}
	if ref, ok := model.ParseUnknownPath(one); !ok || ref.Param != "maven" || ref.Key != "org.apache.struts:struts2-core" {
		t.Errorf("%+v", ref)
	}
}

// The search for devices and the fact use the same words for what a device is.
func TestKindsOfDevicesAreThoseOfTheSearch(t *testing.T) {
	var kinds []string
	for _, k := range sweep.Kinds() {
		kinds = append(kinds, string(k))
	}
	if !slices.Equal(kinds, model.DeviceKinds()) {
		t.Errorf("%s and %s", strings.Join(kinds, " "), strings.Join(model.DeviceKinds(), " "))
	}
}
