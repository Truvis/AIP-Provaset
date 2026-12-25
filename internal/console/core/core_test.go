package core

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"provaset/internal/model"
	"provaset/internal/tools/consolestubs/stubs"
)

func TestStubsAreUpToDate(t *testing.T) {
	want, err := stubs.Generate(".", "unimplemented.go")
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile("unimplemented.go")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Error("unimplemented.go is out of date. Run: go generate ./internal/console/core")
	}
	doc, err := os.ReadFile("../../../docs/CONSOLE_API.md")
	if err != nil {
		t.Fatal(err)
	}
	if want, err = stubs.Document(".", doc); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(doc, want) {
		t.Error("docs/CONSOLE_API.md is out of date. Run: go generate ./internal/console/core")
	}
}

// TestUnimplementedServices calls every method of every service: each must
// answer with a clear error and none may panic.
func TestUnimplementedServices(t *testing.T) {
	v := reflect.ValueOf(NewUnimplementedServices())
	calls := 0
	for i := range v.NumField() {
		field := v.Field(i)
		if field.IsNil() {
			t.Errorf("Services.%s is nil", v.Type().Field(i).Name)
			continue
		}
		iface := field.Type()
		for j := range iface.NumMethod() {
			m := field.Method(j)
			args := make([]reflect.Value, m.Type().NumIn())
			for k := range args {
				args[k] = reflect.Zero(m.Type().In(k))
			}
			out := m.Call(args)
			err, _ := out[len(out)-1].Interface().(error)
			name := iface.Name() + "." + iface.Method(j).Name
			if !errors.Is(err, ErrNotImplemented) || !strings.Contains(err.Error(), name) {
				t.Errorf("%s returns %v", name, err)
			}
			calls++
		}
	}
	if calls < 80 {
		t.Errorf("only %d methods were called", calls)
	}
}

// TestNoServiceReturnsASealedSecret walks every type that a page or the API
// can get from a service. None may hold an encrypted secret or a password
// hash.
func TestNoServiceReturnsASealedSecret(t *testing.T) {
	forbidden := map[reflect.Type]bool{
		reflect.TypeFor[Sealed]():           true,
		reflect.TypeFor[CredentialSecret](): true,
		reflect.TypeFor[UserAuth]():         true,
	}
	seen := map[reflect.Type]bool{}
	var walk func(path string, typ reflect.Type)
	walk = func(path string, typ reflect.Type) {
		if forbidden[typ] {
			t.Errorf("%s gives away a %s", path, typ)
		}
		if seen[typ] {
			return
		}
		seen[typ] = true
		switch typ.Kind() {
		case reflect.Pointer, reflect.Slice, reflect.Array:
			walk(path, typ.Elem())
		case reflect.Map:
			walk(path, typ.Key())
			walk(path, typ.Elem())
		case reflect.Struct:
			for i := range typ.NumField() {
				walk(path+"."+typ.Field(i).Name, typ.Field(i).Type)
			}
		}
	}
	services := reflect.TypeFor[Services]()
	for i := range services.NumField() {
		iface := services.Field(i).Type
		for j := range iface.NumMethod() {
			m := iface.Method(j)
			for k := range m.Type.NumOut() {
				walk(iface.Name()+"."+m.Name, m.Type.Out(k))
			}
		}
	}
	if len(seen) < 50 {
		t.Errorf("only %d types were looked at", len(seen))
	}
}

func TestSealedHidesItself(t *testing.T) {
	secret := struct {
		Key Sealed `json:"key"`
	}{Sealed("very secret bytes")}
	js, err := json.Marshal(secret)
	if err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	slog.New(slog.NewTextHandler(&log, nil)).Info("x", "key", secret.Key, "whole", secret)
	for _, s := range []string{string(js), log.String(), fmt.Sprint(secret), fmt.Sprintf("%+v %#v %s", secret, secret, secret.Key)} {
		if strings.Contains(s, "secret bytes") || !strings.Contains(s, "sealed") {
			t.Errorf("shows the secret: %s", s)
		}
	}
}

func TestRoles(t *testing.T) {
	// The table of CONSOLE.md section 5.
	for _, tc := range []struct {
		has  Role
		want string
	}{
		{RoleViewer, "viewer"},
		{RoleOperator, "viewer operator"},
		{RoleReviewer, "viewer reviewer"},
		{RoleAdmin, "viewer operator admin"},
	} {
		var got []string
		for _, r := range AllRoles() {
			if (Roles{tc.has}).Has(r) {
				got = append(got, string(r))
			}
		}
		if s := strings.Join(got, " "); s != tc.want {
			t.Errorf("%s grants %q, want %q", tc.has, s, tc.want)
		}
	}
	if (Roles{}).HasAny(AllRoles()...) || (Roles{RoleAdmin}).HasAny() {
		t.Error("no role and no requirement must both refuse")
	}
	got, err := ParseRoles([]string{"viewer", " admin", "viewer"})
	if err != nil || len(got) != 2 || got[0] != RoleAdmin {
		t.Errorf("ParseRoles: %v %v", got, err)
	}
	if _, err := ParseRoles([]string{"root"}); !errors.Is(err, ErrInvalid) {
		t.Errorf("ParseRoles accepts root: %v", err)
	}
	if got := (Roles{RoleOperator, RoleReviewer}).Intersect(Roles{RoleAdmin}); len(got) != 1 || got[0] != RoleOperator {
		t.Errorf("Intersect: %v", got)
	}
}

func TestPrincipal(t *testing.T) {
	now := t1
	user := Principal{Kind: KindUser, ID: "u", UserID: "u", Roles: Roles{RoleAdmin}, ProofAt: now.Add(-time.Minute)}
	code := func(err error) Code {
		if err == nil {
			return ""
		}
		return AsError(err).Code
	}
	with := func(f func(*Principal)) Principal { p := user; f(&p); return p }
	for _, tc := range []struct {
		name string
		got  error
		want Code
	}{
		{"zero principal", Principal{}.Require(RoleViewer), CodeUnauthenticated},
		{"zero principal with roles", Principal{Roles: Roles{RoleAdmin}}.Require(RoleViewer), CodeUnauthenticated},
		{"admin as operator", user.Require(RoleOperator), ""},
		{"admin as reviewer", user.Require(RoleReviewer), CodeForbidden},
		{"one of two roles", user.Require(RoleReviewer, RoleViewer), ""},
		{"no role named", user.Require(), CodeForbidden},
		{"code outstanding", with(func(p *Principal) { p.Pending = PendingCode }).Require(RoleViewer), CodeCodeRequired},
		{"password outstanding", with(func(p *Principal) { p.Pending = PendingPassword }).Require(RoleViewer), CodeAccountIncomplete},
		{"enrolment outstanding", with(func(p *Principal) { p.Pending = PendingEnrolment }).Require(RoleViewer), CodeAccountIncomplete},
		{"unknown pending state", with(func(p *Principal) { p.Pending = "x" }).Require(RoleViewer), CodeAccountIncomplete},
		{"system as reviewer", System("engine").Require(RoleReviewer), CodeForbidden},
		{"system as admin", System("engine").Require(RoleAdmin), ""},

		{"fresh proof", user.RequireProof(now), ""},
		{"proof at the limit", with(func(p *Principal) { p.ProofAt = now.Add(-ProofMaxAge) }).RequireProof(now), ""},
		{"old proof", with(func(p *Principal) { p.ProofAt = now.Add(-ProofMaxAge - time.Second) }).RequireProof(now), CodeProofRequired},
		{"no proof", with(func(p *Principal) { p.ProofAt = time.Time{} }).RequireProof(now), CodeProofRequired},
		{"proof from the future", with(func(p *Principal) { p.ProofAt = now.Add(time.Minute) }).RequireProof(now), CodeProofRequired},
		{"token", with(func(p *Principal) { p.Kind = KindToken }).RequireProof(now), CodeProofRequired},
		{"system proof", System("engine").RequireProof(now), ""},
	} {
		if got := code(tc.got); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestErrors(t *testing.T) {
	cause := errors.New("disk /dev/secret failed")
	e := fmt.Errorf("while saving: %w", Conflictf("The name %q is taken.", "x"))
	if !errors.Is(e, ErrConflict) || errors.Is(e, ErrNotFound) {
		t.Error("errors.Is does not follow the code")
	}
	if errors.Is(ErrConflict, Conflictf("another")) {
		t.Error("a target with a message must not match by code alone")
	}
	if !errors.Is(ErrHostKeyChanged, ErrConflict) || errors.Is(ErrHostKeyNotApproved, ErrHostKeyChanged) {
		t.Error("the host key errors must be told apart")
	}
	in := AsError(cause)
	if in.Code != CodeInternal || strings.Contains(in.Message, "/dev/secret") || !errors.Is(in, cause) {
		t.Errorf("an unknown error must become an internal one that hides its text: %+v", in)
	}
	if AsError(nil) != nil {
		t.Error("AsError(nil) must be nil")
	}
	if got := AsError(e); got.Code != CodeConflict || got.Message != `The name "x" is taken.` {
		t.Errorf("AsError: %+v", got)
	}
	if s := (&Error{Code: CodeInvalid, Field: "name", Message: "Too long.", Err: cause}).Error(); s != "invalid (name): Too long.: disk /dev/secret failed" {
		t.Errorf("text for the log: %s", s)
	}
}

func TestVisible(t *testing.T) {
	for _, tc := range []struct {
		in   string
		max  int
		want string
	}{
		{"nginx/1.20.1", 0, "nginx/1.20.1"},
		{"Zürich 東京 \U0001F600", 0, "Zürich 東京 \U0001F600"},
		{"a\nb\r\tc", 0, "a b  c"},
		{"a\x00\x1b[31mred", 0, "a[U+0000][U+001B][31mred"},
		{"abc\u202ecba", 0, "abc[U+202E]cba"},       // right-to-left override
		{"a\u2066b\u2069", 0, "a[U+2066]b[U+2069]"}, // isolates
		{"zero\u200bwidth\ufeff", 0, "zero[U+200B]width[U+FEFF]"},
		{"no-break\u00a0space\u2003", 0, "no-break[U+00A0]space[U+2003]"},
		{"tag\U000E0041", 0, "tag[U+E0041]"},
		{"line\u2028sep", 0, "line[U+2028]sep"},
		{"bad\xff\xfeutf", 0, "bad[0xFF][0xFE]utf"},
		{"real \ufffd", 0, "real \ufffd"},
		{"abcdef", 3, "abc [...]"},
		{"abc", 3, "abc"},
		{"äöü", 2, "äö [...]"},
		{"<script>", 0, "<script>"}, // escaping is not its job
	} {
		if got := Visible(tc.in, tc.max); got != tc.want {
			t.Errorf("Visible(%q, %d) = %q, want %q", tc.in, tc.max, got, tc.want)
		}
	}
}

func TestSafeLink(t *testing.T) {
	for _, good := range []string{"https://example.com", "https://example.com/a?b=c#d", "HTTPS://EXAMPLE.com/x"} {
		if _, ok := SafeLink(good); !ok {
			t.Errorf("%s must be a link", good)
		}
	}
	for _, bad := range []string{"", "http://example.com", "javascript:alert(1)", "//example.com", "https://", "https:example.com",
		"https://user@example.com", "https://a:b@example.com/", " https://example.com", "https://example.com/\u202e", "https://example.com/a b",
		"data:text/html,x", "https://example.com/" + strings.Repeat("a", 2048)} {
		if got, ok := SafeLink(bad); ok {
			t.Errorf("%q must not be a link, got %s", bad, got)
		}
	}
}

func TestIDs(t *testing.T) {
	seen := map[string]bool{}
	for range 1000 {
		id := NewID()
		if !ValidID(id) || seen[id] {
			t.Fatalf("bad id %q", id)
		}
		seen[id] = true
	}
	for _, bad := range []string{"", "abc", strings.Repeat("a", 27), strings.Repeat("A", 26), strings.Repeat("a", 25) + "1", strings.Repeat("a", 25) + "/"} {
		if ValidID(bad) {
			t.Errorf("%q must not be an id", bad)
		}
	}
}

func TestPageSize(t *testing.T) {
	for limit, want := range map[int]int{-1: 50, 0: 50, 1: 1, 200: 200, 201: 200} {
		if got := (Page{Limit: limit}).Size(); got != want {
			t.Errorf("limit %d gives %d rows, want %d", limit, got, want)
		}
	}
}

func TestUserNames(t *testing.T) {
	for _, good := range []string{"a", "Anna.Smith", "ops-1@example.com", "9lives", strings.Repeat("x", MaxUserName)} {
		if err := CheckUserName(good); err != nil {
			t.Errorf("%q: %v", good, err)
		}
	}
	for _, bad := range []string{"", ".a", "-x", "a b", "ann\u0430", "a\x00", strings.Repeat("x", MaxUserName+1)} {
		if CheckUserName(bad) == nil {
			t.Errorf("%q must not be a user name", bad)
		}
	}
	if UserNameKey("Anna") != UserNameKey("aNNa") {
		t.Error("names must be compared without case")
	}
}

func TestCadence(t *testing.T) {
	for _, tc := range []struct {
		c     Cadence
		field string // "" means valid
	}{
		{Cadence{Kind: CadenceHourly, Minute: 5}, ""},
		{Cadence{Kind: CadenceHours, Hours: 6}, ""},
		{Cadence{Kind: CadenceDaily, Hour: 2, Minute: 30, Zone: "Europe/Berlin"}, ""},
		{Cadence{Kind: CadenceWeekly, Weekday: time.Sunday, Zone: "UTC"}, ""},
		{Cadence{}, "cadence"},
		{Cadence{Kind: "monthly"}, "cadence"},
		{Cadence{Kind: CadenceHours, Hours: 1}, "hours"},
		{Cadence{Kind: CadenceHours, Hours: 24}, "hours"},
		{Cadence{Kind: CadenceHourly, Minute: 60}, "time"},
		{Cadence{Kind: CadenceDaily, Hour: 24, Zone: "UTC"}, "time"},
		{Cadence{Kind: CadenceDaily}, "zone"},
		{Cadence{Kind: CadenceDaily, Zone: "Local"}, "zone"},
		{Cadence{Kind: CadenceDaily, Zone: "Mars/Olympus"}, "zone"},
		{Cadence{Kind: CadenceWeekly, Weekday: 7, Zone: "UTC"}, "weekday"},
	} {
		err := tc.c.Check()
		switch {
		case tc.field == "" && err != nil:
			t.Errorf("%+v: %v", tc.c, err)
		case tc.field != "" && (err == nil || AsError(err).Field != tc.field):
			t.Errorf("%+v: got %v, want a problem with %s", tc.c, err, tc.field)
		}
	}
}

func TestNextStep(t *testing.T) {
	for _, tc := range []struct {
		name string
		m    Machine
		want SetupStep
	}{
		{"new ssh machine", Machine{Kind: AccessSSH, HostKey: HostKeyNone}, StepCredential},
		{"key picked", Machine{Kind: AccessSSH, CredentialID: "c", HostKey: HostKeyNone}, StepHostKey},
		{"host key waits", Machine{Kind: AccessSSH, CredentialID: "c", HostKey: HostKeyWaiting}, StepHostKey},
		{"host key changed later", Machine{Kind: AccessSSH, CredentialID: "c", HostKey: HostKeyChanged, LastGoodScanAt: t0}, StepHostKey},
		{"host key approved", Machine{Kind: AccessSSH, CredentialID: "c", HostKey: HostKeyApproved}, StepCheck},
		{"checked", Machine{Kind: AccessSSH, CredentialID: "c", HostKey: HostKeyApproved, AccessCheckedAt: t0}, StepScan},
		{"scanned", Machine{Kind: AccessSSH, CredentialID: "c", HostKey: HostKeyApproved, LastGoodScanAt: t0}, StepDone},
		{"web address", Machine{Kind: AccessWeb, HostKey: HostKeyNone}, StepCheck},
		{"web address scanned", Machine{Kind: AccessWeb, LastGoodScanAt: t0}, StepDone},
	} {
		if got := tc.m.NextStep(); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestDay(t *testing.T) {
	zone := time.FixedZone("x", 14*3600)
	d := DayOf(time.Date(2026, 12, 26, 1, 0, 0, 0, zone))
	if d != "2026-12-25" || !d.Time().Equal(time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("got %s %v", d, d.Time())
	}
}

func TestLabels(t *testing.T) {
	seen := map[string]bool{}
	add := func(s string) {
		if s == "" || strings.HasPrefix(s, "Unknown") || seen[s] {
			t.Errorf("label %q is empty, missing or used twice", s)
		}
		seen[s] = true
	}
	for _, v := range model.Verdicts() {
		add(VerdictLabel(v))
	}
	for _, s := range FindingStates() {
		add(StatusLabel(s))
	}
	for _, r := range []Resolution{ResolvedFixedVersion, ResolvedPackageGone, ResolvedBelowIntroduced, ResolvedNotAffected, ResolvedBanner, ResolvedOther} {
		add(ResolutionLabel(r))
	}
}
