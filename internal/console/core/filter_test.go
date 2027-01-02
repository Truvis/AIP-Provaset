package core

import (
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"

	"provaset/internal/model"
)

// TestFilterRoundTrip fills every field of the filters by reflection, so that
// a field that is added later cannot be forgotten in the URL.
func TestFilterRoundTrip(t *testing.T) {
	yes := true
	f := FindingFilter{
		States: []FindingState{FindingOpen, FindingAccepted}, Verdicts: []model.Verdict{model.VerdictExposed}, Priorities: []model.Level{model.LevelHigh, model.LevelLow},
		Machines: []string{"m1", "m2"}, Tags: []string{"a&b=c", "ü"}, DetectionID: det, KEV: &yes, Reviewed: new(bool), NotChecked: &yes, Owners: []string{"db team"}, NoOwner: true,
		Work: []WorkState{WorkReportedFixed}, DueBefore: t0, Overdue: true, FixKey: Fix{Kind: FixUpdate, Package: "x"}.Key(), FixKinds: []FixKind{FixNone},
		Use: []model.UseState{model.UseNow, model.UseNotKnown}, Answers: []model.Answer{model.AnswerYes, model.AnswerNotInUse}, Exceptions: []ExceptionKind{ExceptionFalseAlarm}, Query: "100% _", SeenSince: t0, OpenedSince: t1, ClosedSince: DayOf(t1).Time(), ClosedBefore: DayOf(t1).Time().AddDate(0, 0, 7),
		Origin: OriginFeed, Internet: ReachNo, Checked: &yes, DueWithin: 7, NoDue: true, OpenedWithin: 30, OpenedBefore: 90, ClosedWithin: 3650,
		Platforms: []string{"debian 12", "rhel 9.4"}, Resolutions: []Resolution{ResolvedPackageGone}, DueMet: new(bool),
		Units: []string{"Shops", ""}, WithTags: []string{"prod"}, Systems: []string{"Debian GNU/Linux 12"}, Products: []string{"openssh", "glibc"}, Importances: []Importance{ImportanceHigh}, Due: []DueSpan{DueLate, DueNever},
		OpenedIn: []string{strings.Repeat("a", 26)}, ClosedIn: []string{strings.Repeat("b", 26)}, TaskID: strings.Repeat("c", 26),
		Attacks: []Attack{AttackUsed, AttackNotKnown}, Ransomware: &yes, OwnReport: new(bool),
		InTask: new(bool), UpdateAttacks: []Attack{AttackCodePublic}, UpdateTask: &yes, UpdateRestart: []RestartKind{RestartMachine, RestartUnknown},
	}
	m := MachineFilter{Query: "web", Kind: AccessSSH, Tag: "prod", CredentialID: "c", HostKey: HostKeyChanged, Enabled: new(bool), Problem: ProblemLastFailed,
		Importance: ImportanceHigh, Internet: ReachYes, Owner: "o", Access: AccessReduced, ErrorKind: ErrorLogin, LostFact: "sshd", ReadLess: true, WaitsForRestart: true,
		Trouble: TroubleLogin, Checked: &yes, OS: "Debian 12", AddedWithin: 7, Findings: FindingsByVersion, Versions: VersionNone, Unsupported: &yes, Unit: "Shops", Containers: ContainersNotKnown}
	// The name of an owner and "nobody" are one parameter, so they are two
	// filters.
	none := MachineFilter{NoOwner: true, NoTag: true, NoOS: true, NoUnit: true}
	for _, v := range []any{f, m} {
		r := reflect.ValueOf(v)
		for i := range r.NumField() {
			if name := r.Type().Field(i).Name; r.Field(i).IsZero() && !slices.Contains([]string{"Removed", "WithoutVersion", "Fixes", "Detections"}, name) && (r.Type() != reflect.TypeOf(none) || reflect.ValueOf(none).Field(i).IsZero()) { // no parameters
				t.Errorf("%s.%s is not covered by this test", r.Type().Name(), name)
			}
		}
	}
	query := EncodeFindingFilter(f).Encode()
	q, err := url.ParseQuery(query)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := ParseFindingFilter(q); err != nil || !reflect.DeepEqual(got, f) {
		t.Errorf("%v\ngot  %+v\nwant %+v", err, got, f)
	}
	for _, m := range []MachineFilter{m, none} {
		q, _ = url.ParseQuery(EncodeMachineFilter(m).Encode())
		if got, err := ParseMachineFilter(q); err != nil || !reflect.DeepEqual(got, m) {
			t.Errorf("%v\ngot  %+v\nwant %+v", err, got, m)
		}
	}
	if got, err := ParseFindingFilter(url.Values{}); err != nil || !reflect.DeepEqual(got, FindingFilter{}) || len(EncodeFindingFilter(FindingFilter{})) != 0 {
		t.Errorf("an empty filter: %+v %v", got, err)
	}
}

// TestBadFilters: a filter that cannot be read is an error. It must not show
// everything.
func TestBadFilters(t *testing.T) {
	for query, field := range map[string]string{
		"state=new": "state", "state=removed": "state", "verdict=not_affected": "verdict", "priority=urgent": "priority", "kev=yes": "kev", "kev=true&kev=false": "kev",
		"stat=open": "stat", "due_before=soon": "due_before", "fix=%25": "fix", "work=done": "work", "sort=urgency": "sort",
		"origin=": "", "origin=rows": "origin", "internet=maybe": "internet", "checked=1": "checked", "due_within=0": "due_within", "due_within=-7": "due_within", "opened_within=07": "opened_within",
		"opened_before=1e3": "opened_before", "closed_within=99999": "closed_within", "resolution=gone": "resolution", "due_met=late": "due_met", "due=soon": "due", "opened_in=1": "opened_in", "task=x": "task", "importance=x": "importance",
		"q=" + strings.Repeat("x", 801): "q", strings.Repeat("&tag=a", 101)[1:]: "tag",
	} {
		q, _ := url.ParseQuery(query)
		if field == "" { // no value is no filter
			if f, err := ParseFindingFilter(q); err != nil || !reflect.DeepEqual(f, FindingFilter{}) {
				t.Errorf("%s: %+v %v", query, f, err)
			}
			continue
		}
		if _, err := ParseFindingFilter(q); err == nil || AsError(err).Field != field {
			t.Errorf("%.40s: %v", query, err)
		}
	}
	if _, err := ParseMachineFilter(url.Values{"access": {"bad"}}); err == nil {
		t.Error("a machine filter with an unknown value")
	}
	q := url.Values{"sort": {"urgency"}, "cursor": {"x"}, "state": {"open"}}
	if f, err := ParseFindingFilter(q, PageParameters()...); err != nil || len(f.States) != 1 {
		t.Errorf("parameters of the page: %+v %v", f, err)
	}
}

// TestStandardFilters: everybody gets them, so each must be a good filter.
func TestStandardFilters(t *testing.T) {
	for _, f := range StandardFilters(FilterFindings) {
		if err := f.Check(); err != nil || f.ID != "" {
			t.Errorf("%s: %v", f.Name, err)
		}
	}
	if n := len(StandardFilters(FilterFindings)); n != 4 {
		t.Errorf("%d standard filters", n)
	}
}

func TestSavedFilterCheck(t *testing.T) {
	good := SavedFilter{Name: "My work", Page: FilterFindings, Query: "state=open&owner=db&sort=due&columns=title"}
	if err := good.Check(); err != nil {
		t.Fatal(err)
	}
	for field, f := range map[string]SavedFilter{
		"name":  {Page: FilterFindings},
		"page":  {Name: "x", Page: "reports"},
		"state": {Name: "x", Page: FilterFixes, Query: "state=bad"},
		"query": {Name: "x", Page: FilterMachines, Query: "%zz"},
	} {
		if err := f.Check(); err == nil || AsError(err).Field != field {
			t.Errorf("%s: %v", field, err)
		}
	}
}

func TestFixOf(t *testing.T) {
	row := func(fixed string) *model.Row {
		return &model.Row{Ecosystem: model.EcosystemDeb, Distro: "debian", Release: "12", Package: "openssl", Fixed: fixed}
	}
	for _, tc := range []struct {
		name    string
		f       *model.Finding
		setting bool
		want    string
	}{
		{"update", &model.Finding{MatchedRow: row("3.0.1")}, false, "update|deb|debian|12|openssl"},
		{"update and a setting", &model.Finding{MatchedRow: row("3.0.1")}, true, "update|deb|debian|12|openssl"},
		{"only a setting", &model.Finding{MatchedRow: row("")}, true, "setting|deb|debian|12|openssl"},
		{"nothing", &model.Finding{MatchedRow: row("")}, false, "no_fix|deb|debian|12|openssl"},
		{"banner or no row", &model.Finding{FixedVersion: "1.2"}, true, "unknown||||"},
		{"no result", nil, false, "unknown||||"},
	} {
		fix := FixOf(tc.f, tc.setting)
		if got := StoredFix(fix); got != tc.want {
			t.Errorf("%s: %s, want %s", tc.name, got, tc.want)
		}
		if back, err := ParseFixKey(fix.Key()); err != nil || back != fix {
			t.Errorf("%s: the key gives back %+v %v", tc.name, back, err)
		}
	}
	a, b := Fix{Kind: FixUpdate, Distro: "a|b"}, Fix{Kind: FixUpdate, Distro: "a", Release: "b"}
	if a.Key() == b.Key() {
		t.Error("two groups have one key")
	}
	for _, bad := range []string{"", "x", "%%%", strings.Repeat("A", 4000)} {
		if _, err := ParseFixKey(bad); err == nil {
			t.Errorf("key %.10q is accepted", bad)
		}
	}
}

func TestHighest(t *testing.T) {
	compare := func(_, a, b string) (int, error) {
		if a == "?" || b == "?" {
			return 0, ErrInvalid
		}
		return strings.Compare(a, b), nil
	}
	if v, ok := Highest(model.EcosystemDeb, []string{"1.2", "1.9", "1.5"}, compare); !ok || v != "1.9" {
		t.Errorf("got %q %v", v, ok)
	}
	if v, ok := Highest(model.EcosystemDeb, []string{"1.2"}, nil); !ok || v != "1.2" {
		t.Errorf("one version needs no comparison: %q %v", v, ok)
	}
	for name, versions := range map[string][]string{"none": nil, "not comparable": {"1", "?"}} {
		if v, ok := Highest(model.EcosystemDeb, versions, compare); ok || v != "" {
			t.Errorf("%s: %q", name, v)
		}
	}
	if _, ok := Highest(model.EcosystemDeb, []string{"1", "2"}, nil); ok {
		t.Error("two versions without a comparison have a highest one")
	}
}

// The two other filters with an address of their own.
func TestTaskAndActivityFilters(t *testing.T) {
	yes := true
	task := TaskFilter{States: []TaskState{TaskToDo, TaskDone}, Mine: true, UserID: "u", TeamID: "t", KEV: &yes, Overdue: true, NotFixed: true, DueWithin: 7, MachineID: "m", FixKey: "f", Query: "open ssh", EndedWithin: 30}
	if got, err := ParseTaskFilter(EncodeTaskFilter(task)); err != nil || !reflect.DeepEqual(got, task) {
		t.Errorf("%v\ngot  %+v\nwant %+v", err, got, task)
	}
	for _, f := range []TaskFilter{{MyTeam: true}, {Nobody: true}, {}} {
		if got, err := ParseTaskFilter(EncodeTaskFilter(f)); err != nil || !reflect.DeepEqual(got, f) {
			t.Errorf("%v\ngot  %+v\nwant %+v", err, got, f)
		}
	}
	line := ActivityFilter{Kinds: []ActivityKind{ActivityScan}, ScanKinds: []ActivityScanKind{ScanByWeb}, Problems: true, Mine: true, ActorID: "a", MachineID: "m", Tag: "t", Owner: "o", Days: 30, To: t0}
	if got, err := ParseActivityFilter(EncodeActivityFilter(line)); err != nil || !reflect.DeepEqual(got, line) {
		t.Errorf("%v\ngot  %+v\nwant %+v", err, got, line)
	}
	for _, q := range []string{"kind=x", "days=93", "days=0", "to=soon", "mine=1", "x=1"} {
		v, _ := url.ParseQuery(q)
		if _, err := ParseActivityFilter(v); err == nil {
			t.Errorf("the time line takes %s", q)
		}
	}
}
