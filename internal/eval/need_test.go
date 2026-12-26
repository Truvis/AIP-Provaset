package eval

import (
	"reflect"
	"testing"

	"provaset/internal/model"
)

func requestIDsOf(reqs []model.FactRequest) []string {
	out := []string{}
	for _, r := range reqs {
		out = append(out, r.ID())
	}
	return out
}

func productRow() model.Row {
	return model.Row{
		ID: "nginx-upstream", Ecosystem: model.EcosystemProduct, Package: model.ProductNginx,
		Fixed: "1.20.1", Status: model.StatusFixed,
		Source: model.RowSource{Name: "example-tracker", URL: "https://example.com/tracker", Licence: "unstated"},
	}
}

func TestNeed(t *testing.T) {
	unitReq := model.FactRequest{Fact: model.FactUnit, Name: testUnit}
	nginxReq := model.FactRequest{Fact: model.FactProduct, Name: model.ProductNginx}
	withUnit := func(d *model.Detection) {
		d.Requires = []model.FactRequest{unitReq}
		d.Exposure = condition(`unit["demo.service"].enabled`)
	}
	withProduct := func(order ...model.Row) func(*model.Detection) {
		return func(d *model.Detection) {
			d.Requires = []model.FactRequest{unitReq, nginxReq}
			d.Exposure = condition(`unit["demo.service"].enabled`)
			d.Applicability.Rows = order
		}
	}
	noPkg := func(f *model.Facts) { f.Pkg = map[string]model.PkgFact{} }
	cases := []struct {
		name  string
		det   *model.Detection
		facts *model.Facts
		want  []string
	}{
		{"affected: the conditions are evaluated", newDetection(withUnit), newFacts(), []string{"unit:demo.service"}},
		{"not installed: nothing", newDetection(withUnit), newFacts(noPkg), []string{}},
		{"fixed version: nothing", newDetection(withUnit), newFacts(func(f *model.Facts) {
			f.Pkg = map[string]model.PkgFact{"demo": {Version: "2.0-1", Manager: model.ManagerDpkg}}
		}), []string{}},
		{"no row for the platform: nothing", newDetection(withUnit), newFacts(func(f *model.Facts) { f.OS.VersionID = "11" }), []string{}},
		{"package list unknown: nothing", newDetection(withUnit), newFacts(func(f *model.Facts) {
			f.Pkg = nil
			f.AddUnknown(model.UnknownPkg, "no database")
		}), []string{}},
		{"version that cannot be compared: nothing", newDetection(withUnit), newFacts(func(f *model.Facts) {
			f.Pkg = map[string]model.PkgFact{"demo": {Version: "not a version", Manager: model.ManagerDpkg}}
		}), []string{}},

		{"product row undecided: the product first", newDetection(withProduct(productRow())), newFacts(), []string{"product:nginx"}},
		{"an affected package: everything, the product row after it", newDetection(withProduct(debRow(), productRow())), newFacts(), []string{"unit:demo.service", "product:nginx"}},
		{"an affected package: everything, the product row before it", newDetection(withProduct(productRow(), debRow())), newFacts(), []string{"unit:demo.service", "product:nginx"}},
		{"a fixed package leaves the product open", newDetection(withProduct(debRow(), productRow())), newFacts(func(f *model.Facts) {
			f.Pkg = map[string]model.PkgFact{"demo": {Version: "2.0-1", Manager: model.ManagerDpkg}}
		}), []string{"product:nginx"}},
		{"product affected: everything", newDetection(withProduct(productRow())), newFacts(func(f *model.Facts) {
			f.Product = map[string]model.ProductFact{"nginx": {Version: "1.20.0"}}
		}), []string{"unit:demo.service", "product:nginx"}},
		{"product known to be absent: does it run all the same", newDetection(withProduct(productRow())), newFacts(func(f *model.Facts) {
			f.Product = map[string]model.ProductFact{}
		}), []string{"proc:nginx"}},
		{"absent, and it runs: from which file", newDetection(withProduct(productRow())), newFacts(func(f *model.Facts) {
			f.Product, f.Proc = map[string]model.ProductFact{}, map[string]model.ProcFact{"nginx": {Running: true}}
		}), []string{"instances:nginx"}},
		{"absent, and it does not run: nothing", newDetection(withProduct(productRow())), newFacts(func(f *model.Facts) {
			f.Product, f.Proc = map[string]model.ProductFact{}, map[string]model.ProcFact{"nginx": {}}
		}), []string{}},
		{"absent, and nobody can say whether it runs: nothing", newDetection(withProduct(productRow())), newFacts(func(f *model.Facts) {
			f.Product = map[string]model.ProductFact{}
			f.AddUnknown("proc.nginx", "hidden")
		}), []string{}},
		{"absent from files without processes: nothing", newDetection(withProduct(productRow())), newFacts(func(f *model.Facts) {
			f.Product, f.Target = map[string]model.ProductFact{}, &model.TargetInfo{Transport: model.TransportRootfs}
		}), []string{}},
		{"product already tried and unknown: nothing", newDetection(withProduct(productRow())), newFacts(func(f *model.Facts) {
			f.AddUnknown("product.nginx", "offline")
		}), []string{}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := requestIDsOf(Need(c.det, c.facts, Options{})); !reflect.DeepEqual(got, c.want) {
				t.Errorf("Need = %v, want %v", got, c.want)
			}
		})
	}
	if got := Need(nil, newFacts(), Options{}); got != nil {
		t.Errorf("Need(nil detection) = %v", got)
	}
	if got := Need(newDetection(), nil, Options{}); got != nil {
		t.Errorf("Need(nil facts) = %v", got)
	}
}
