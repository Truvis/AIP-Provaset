package model_test

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"provaset/internal/model"
	"provaset/schema"
)

// Every field of a program and of an installed package is in the schema of the report, which
// refuses what it does not know.
func TestInventoryIsInTheSchema(t *testing.T) {
	program := model.RunningProgram{Name: "sshd", With: "python3", Package: "openssh-server", Version: "9.2", Place: "/opt/app", Account: "root", Processes: 1,
		Since: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), Unit: "ssh.service", Starts: model.HowStarts, Ports: []model.OpenPort{{Proto: "tcp", Port: 22, Address: "0.0.0.0"}}}
	pkg := model.InventoryPackage{Name: "openssh-server", Version: "9.2", Source: "openssh", Arch: "amd64", Maker: "Debian", InUse: model.HowRuns}
	for _, v := range []reflect.Value{reflect.ValueOf(&program).Elem(), reflect.ValueOf(&pkg).Elem()} {
		for i := range v.NumField() {
			if v.Field(i).Kind() == reflect.Bool {
				v.Field(i).SetBool(true)
			}
			if name, _, _ := strings.Cut(v.Type().Field(i).Tag.Get("json"), ","); v.Field(i).IsZero() && name != "-" {
				t.Errorf("%s: fill %s in this test", v.Type(), name)
			}
		}
	}
	data, err := json.Marshal(model.Inventory{Programs: []model.RunningProgram{program}, Packages: []model.InventoryPackage{pkg}})
	if err != nil {
		t.Fatal(err)
	}
	if err := schema.Validate(schema.ReportID+"#/$defs/inventory", data); err != nil {
		t.Errorf("%s\n%v", data, err)
	}
}
