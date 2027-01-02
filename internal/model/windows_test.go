package model_test

import (
	"encoding/json"
	"slices"
	"testing"
	"time"

	"provaset/internal/model"
	"provaset/schema"
)

func windowsFacts() *model.Facts {
	return &model.Facts{
		Target: &model.TargetInfo{ID: "host-1", Transport: model.TransportFacts, CollectedAt: time.Date(2026, 12, 25, 9, 0, 0, 0, time.UTC)},
		OS: &model.OSFact{ID: model.WindowsServer, VersionID: "2022", Family: model.FamilyWindows, PrettyName: "Windows Server 2022",
			Build: "10.0.20348.6016", Installation: "Server Core", Edition: "ServerStandard", Arch: "x64"},
		WinUpdate:     &model.WinUpdateFact{KB: []model.WinKB{{ID: "KB5075942", Installed: "2026-12-09"}, {ID: "KB5075943"}}, RestartDue: model.Bool(false), LastBoot: time.Date(2026, 12, 9, 3, 0, 0, 0, time.UTC)},
		WinReg:        map[string]model.WinRegFact{"smb1_server": {}, "ldap_signing": {Exists: true, Value: "2"}},
		WinSvc:        map[string]model.WinSvcFact{"spooler": {Exists: true, Start: "auto", Running: model.Bool(true)}},
		WinRole:       map[string]model.WinRoleFact{"dns": {Installed: true}},
		SecureBoot:    &model.SecureBootFact{Enabled: model.Bool(true)},
		NotApplicable: []string{model.FactPkg},
		Unknown:       []model.UnknownFact{{Path: "secureboot.ca2011_revoked", Reason: "needs administrator rights"}},
	}
}

func TestWindowsFactsFitTheSchema(t *testing.T) {
	f := windowsFacts()
	raw, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	if err := schema.Validate(schema.FactsID, raw); err != nil {
		t.Errorf("the facts of a Windows machine do not pass the schema: %v\n%s", err, raw)
	}
	if !f.IsWindows() || f.Applies(model.FactPkg) || !f.Applies(model.FactOS) {
		t.Error("the family or the list of what does not apply is not read")
	}
	if got, want := f.Groups(), append([]string{model.FactOS}, model.WindowsFactNames()...); !slices.Equal(got, want) {
		t.Errorf("groups %v, want %v", got, want)
	}
}

func TestWindowsUnknownPaths(t *testing.T) {
	for path, want := range map[string]model.UnknownRef{
		"os.build":                  {Fact: "os", Field: "build"},
		"winupdate":                 {Fact: "winupdate"},
		"winupdate.restart_due":     {Fact: "winupdate", Field: "restart_due"},
		"winreg.smb1_server":        {Fact: "winreg", Param: "smb1_server"},
		"winsvc.spooler":            {Fact: "winsvc", Param: "spooler"},
		"winsvc.spooler.running":    {Fact: "winsvc", Param: "spooler", Field: "running"},
		"winrole.ad-ds":             {Fact: "winrole", Param: "ad-ds"},
		"secureboot.ca2011_revoked": {Fact: "secureboot", Field: "ca2011_revoked"},
	} {
		if got, ok := model.ParseUnknownPath(path); !ok || got != want {
			t.Errorf("%s: %+v %v, want %+v", path, got, ok, want)
		}
	}
	for _, path := range []string{`winreg.HKLM\SOFTWARE`, "winreg.", "os.serial", "winupdate.kb.1", "winsvc.spooler.path"} {
		if model.ValidUnknownPath(path) {
			t.Errorf("%s is accepted", path)
		}
	}
	if !model.UnknownCovers("winupdate", "winupdate.kb") || !model.UnknownCovers("winsvc.spooler", "winsvc.spooler.running") ||
		model.UnknownCovers("winsvc.spooler", "winsvc.spoolerx.running") || model.UnknownCovers("winsvc.spooler.start", "winsvc.spooler.start") == false {
		t.Error("a fact does not cover its own parts, or covers those of another")
	}
}
