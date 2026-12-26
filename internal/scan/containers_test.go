package scan

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"provaset/internal/content"
	"provaset/internal/model"
	"provaset/internal/report"
	"provaset/schema"
)

// withContainers makes n containers of Docker run on a host.
func withContainers(h *fakeHost, n int) *fakeHost {
	h.files["proc/self/cgroup"], h.files["proc/1/cgroup"] = "0::/user.slice\n", "0::/init.scope\n"
	for i := range n {
		h.files[fmt.Sprintf("proc/%d/cgroup", 800+i)] = fmt.Sprintf("0::/system.slice/docker-%064x.scope\n", i)
	}
	return h
}

// TestContainersAreARemark: a machine with containers has the findings, verdicts
// and counts that it has without them, and says that they were not looked into.
func TestContainersAreARemark(t *testing.T) {
	files := map[string][]string{"debian 12": {`{"package":"demo","fixed":{"2.0-1":["2099-0001"],"0.5-1":["2099-0003"]}}`}}
	set := func() *content.Set { return withRows(t, contentSet(t, detection(t, "CVE-2099-0005")), nil, files) }
	const reason = "3 containers run here (Docker). This scan did not look into them"
	unread := "it is not known whether containers run here: the processes cannot be listed: /proc: does not exist"
	var plain model.TargetReport
	var plainResults []Result
	for _, c := range []struct {
		name            string
		host            *fakeHost
		reason, summary string // of row_data.not_checked and of incomplete
	}{
		{"none", withContainers(hostWith(debian12, [3]string{"demo", "1.0-1", ""}), 0), "", ""},
		{"three", withContainers(hostWith(debian12, [3]string{"demo", "1.0-1", ""}), 3), reason, "this scan did not look into the software of 3 containers that run here"},
		{"not known", &fakeHost{noProc: true, files: hostWith(debian12, [3]string{"demo", "1.0-1", ""}).files}, unread, "it is not known whether containers run here"},
	} {
		var results []Result
		tr := scanOne(t, set(), c.host, func(o *Options) { o.OnResult = func(_ string, r Result) { results = append(results, r) } })
		var said, gaps []string
		for _, n := range tr.RowData.NotChecked {
			said = append(said, n.Package+": "+n.Reason)
		}
		gaps = tr.Incomplete
		want, wantGaps := []string(nil), []string(nil)
		if c.reason != "" {
			want, wantGaps = []string{model.RunningContainers + ": " + c.reason}, []string{c.summary}
		}
		if !slices.Equal(said, want) || !slices.Equal(gaps, wantGaps) || tr.Containers == nil || tr.Containers.Open() != (c.reason != "") {
			t.Errorf("%s: %q, %q, %+v", c.name, said, gaps, tr.Containers)
		}
		rep := &model.Report{ScannerVersion: "test", GeneratedAt: rowsTime, Targets: []model.TargetReport{tr}}
		rep.Normalize()
		rep.Tally()
		var table bytes.Buffer
		if err := report.WriteTable(&table, rep); err != nil {
			t.Fatal(err)
		}
		for _, line := range []string{"  INCOMPLETE: " + c.summary + "\n", "  not checked: running containers  " + c.reason + "\n"} {
			if strings.Contains(table.String(), line) != (c.reason != "") {
				t.Errorf("%s: the line %q in\n%s", c.name, line, table.String())
			}
		}
		if strings.Contains(table.String(), "not compared") {
			t.Errorf("%s: containers are counted as packages:\n%s", c.name, table.String())
		}
		// Everything else is the same.
		tr.Containers, tr.Incomplete, tr.RowData.NotChecked = nil, nil, []model.NotChecked{}
		tr.FactsSummary.CollectedAt = rowsTime
		tr.Inventory = nil // says for itself what it could not read of the processes
		if c.name == "none" {
			plain, plainResults = tr, results
			if tr.Counts.Exposed == 0 || len(results) == 0 {
				t.Fatalf("nothing to compare: %+v", tr)
			}
		} else if !reflect.DeepEqual(asText(t, tr), asText(t, plain)) || !reflect.DeepEqual(asText(t, results), asText(t, plainResults)) {
			t.Errorf("%s: another result:\n%s\n%s", c.name, asText(t, tr), asText(t, plain))
		}
	}
}

func asText(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestContainersOfAnImage: an unpacked image does not run, so nothing is said
// about containers there, and it can be checked in full.
func TestContainersOfAnImage(t *testing.T) {
	set := withRows(t, contentSet(t), nil, map[string][]string{"debian 12": {`{"package":"demo","unfixed":["2099-0001"]}`}})
	h := hostWith(debian12, [3]string{"demo", "1.0-1", ""})
	h.offline = true
	if tr := scanOne(t, set, h); tr.Containers != nil || len(tr.Incomplete)+len(tr.RowData.NotChecked) != 0 {
		t.Errorf("%+v, %q, %+v", tr.Containers, tr.Incomplete, tr.RowData.NotChecked)
	}
}

// TestEveryEngineIsInTheSchema: a name that the schema does not know would make the
// whole report invalid.
func TestEveryEngineIsInTheSchema(t *testing.T) {
	c := &model.Containers{Unknown: "x"}
	for _, name := range model.ContainerEngines() {
		c.Add(name)
	}
	rep := func(c *model.Containers) *model.Report {
		r := &model.Report{ScannerVersion: "test", GeneratedAt: rowsTime, Targets: []model.TargetReport{{Target: "ssh://scan@host", Transport: model.TransportSSH, Containers: c}}}
		r.Normalize()
		r.Tally()
		return r
	}
	check := func(r *model.Report) error {
		var out bytes.Buffer
		if err := report.WriteJSON(&out, r); err != nil {
			t.Fatal(err)
		}
		return schema.Validate(schema.ReportID, out.Bytes())
	}
	if err := check(rep(c)); err != nil {
		t.Error(err)
	}
	if err := check(rep(&model.Containers{})); err != nil { // nil engines become a list
		t.Error(err)
	}
	c.Add("another one")
	if check(rep(c)) == nil {
		t.Error("the schema accepts any name")
	}
}
