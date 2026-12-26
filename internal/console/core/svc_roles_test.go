package core_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"reflect"
	"slices"
	"strings"
	"testing"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// TestRolesOfTheWork calls every method of the services for work, activity,
// groups, the start pages and the appearance with every role, with nobody and
// with an account that has something else to do first. Who may do what is
// written here once more, on purpose. A method that is not in the list fails.
func TestRolesOfTheWork(t *testing.T) {
	o := newOffice(t)
	looks := core.NewAppearanceService(o.store, o.now)
	activity := core.NewActivityService(o.store, o.now)
	start := core.NewStartService(o.store, o.content, core.NewDashboardService(o.store, o.content, nil, o.now), activity, looks, o.now)
	services := core.Services{Appearances: looks, Teams: o.teams, Tasks: o.tasks, Comments: o.comments, Inbox: o.inbox, Requests: o.requests, Groups: core.NewGroupService(o.store, nil), Activity: activity, Start: start,
		Walls: core.NewWallService(o.store, start, looks, o.now), OwnReports: core.NewOwnReportService(o.store, o.now), SavedFilters: core.NewFilterService(o.store, o.now),
		Attacks: core.NewAttackService(o.store, noAttacks{}, nil, o.now)}
	const viewer, contributor, operator, admin, open, system = core.RoleViewer, core.RoleContributor, core.RoleOperator, core.RoleAdmin, core.Role("no session"), core.Role("the console")
	needs := map[string]core.Role{
		// The page for signing in has a look too, and the file is a stylesheet.
		"Appearances.State": open, "Appearances.Stylesheet": open,
		"Appearances.Choose": viewer, "Appearances.Organisation": viewer, "Appearances.SetOrganisation": admin, "Appearances.CheckColour": admin,
		"Teams.List": viewer, "Teams.Get": viewer, "Teams.Mine": viewer, "Teams.Assignable": viewer, "Teams.Create": admin, "Teams.Update": admin, "Teams.Delete": admin,
		"Tasks.List": viewer, "Tasks.Board": viewer, "Tasks.Get": viewer, "Tasks.History": viewer, "Tasks.OfFindings": viewer, "Tasks.Calendar": viewer,
		"Tasks.Plan": operator, "Tasks.Create": operator, "Tasks.AddMachines": operator, "Tasks.Change": contributor, "Tasks.CheckAgain": contributor, "Tasks.Sweep": system,
		"Comments.List": viewer, "Comments.Add": contributor, "Comments.Edit": contributor, "Comments.Remove": admin,
		"Inbox.ForMe": viewer, "Inbox.Count": viewer, "Inbox.Read": viewer, "Inbox.Watches": viewer, "Inbox.Watch": viewer, "Inbox.Watching": viewer, "Inbox.WatchedBy": viewer,
		"Requests.List": viewer, "Requests.Ask": viewer, "Requests.Answer": contributor, "Requests.NameOwner": operator, "Requests.AskAboutAccess": operator,
		"Attacks.Record": viewer, "Attacks.CVE": viewer, "Attacks.Machines": viewer, "Attacks.Overview": viewer, "Attacks.Changes": viewer, "Attacks.Settings": viewer, "Attacks.SaveSettings": admin,
		"Groups.Findings": viewer, "Groups.Board": viewer, "Activity.List": viewer, "Activity.Groups": viewer, "Activity.Export": viewer, "Start.Page": viewer,
		"Walls.List": admin, "Walls.Create": admin, "Walls.Revoke": admin, "Walls.Screen": open,
		"OwnReports.List": viewer, "OwnReports.Get": viewer, "OwnReports.For": viewer, "OwnReports.Settings": viewer, "OwnReports.Save": operator, "OwnReports.Delete": operator,
		"OwnReports.PreviewImport": operator, "OwnReports.Import": operator, "OwnReports.SaveSettings": admin,
		"SavedFilters.Pins": viewer, "SavedFilters.SetPins": viewer,
	}
	// What each role includes (CONSOLE.md section 5 and CONSOLE_NEXT.md N9).
	may := map[core.Role][]core.Role{
		viewer: {viewer}, contributor: {viewer, contributor}, operator: {viewer, contributor, operator}, core.RoleReviewer: {viewer}, core.RoleAuditor: {viewer}, admin: {viewer, contributor, operator, admin},
	}
	for role, included := range may {
		p := benchUser("x", role)
		for _, r := range core.AllRoles() {
			if known := slices.Contains([]core.Role{viewer, contributor, operator, admin}, r); known && slices.Contains(included, r) != (p.Require(r) == nil) {
				t.Errorf("the role %s includes %s: %v", role, r, p.Require(r))
			}
		}
	}

	refusals := []core.Code{core.CodeForbidden, core.CodeUnauthenticated, core.CodeAccountIncomplete}
	all := reflect.ValueOf(services)
	called := 0
	for i := range all.NumField() {
		area := all.Type().Field(i).Name
		if all.Field(i).IsNil() {
			continue
		}
		wanted := all.Type().Field(i).Type
		for m := range wanted.NumMethod() {
			name := area + "." + wanted.Method(m).Name
			need, known := needs[name]
			if !known {
				if area != "SavedFilters" { // the others are in TestRolesOfTheServices
					t.Errorf("%s: who may call it?", name)
				}
				continue
			}
			called++
			method := all.Field(i).MethodByName(wanted.Method(m).Name)
			call := func(p core.Principal) (core.Code, error) {
				var args []reflect.Value
				for k := range method.Type().NumIn() {
					if method.Type().IsVariadic() && k == method.Type().NumIn()-1 {
						break
					}
					args = append(args, argument(method.Type().In(k), p))
				}
				out := method.Call(args)
				err, _ := out[len(out)-1].Interface().(error)
				var e *core.Error
				if errors.As(err, &e) && slices.Contains(refusals, e.Code) {
					return e.Code, err
				}
				return "", err
			}
			if need == system {
				continue // it takes no principal
			}
			for role, allowed := range may {
				code, err := call(benchUser("x", role))
				switch {
				case name == "Walls.Screen":
					if code != core.CodeUnauthenticated {
						t.Errorf("a screen without its key: %v", err)
					}
				case need == open && code != "", need != open && (code != "") == slices.Contains(allowed, need):
					// A contributor with no team is refused for an object, never for
					// one that does not exist.
					t.Errorf("%s as %s: %v", name, role, err)
				}
			}
			if need == open {
				continue
			}
			if code, err := call(core.Principal{}); code != core.CodeUnauthenticated {
				t.Errorf("%s without a session: %v", name, err)
			}
			pending := benchUser("x", core.AllRoles()...)
			pending.Pending = core.PendingPassword
			if code, err := call(pending); code != core.CodeAccountIncomplete {
				t.Errorf("%s before the password was changed: %v", name, err)
			}
		}
	}
	if called != len(needs) {
		t.Errorf("%d methods were called, and the list has %d", called, len(needs))
	}
}

// argument makes something to call a method with: an id that nobody has for a
// text, and the zero value for the rest.
func argument(of reflect.Type, p core.Principal) reflect.Value {
	switch of {
	case reflect.TypeFor[context.Context]():
		return reflect.ValueOf(bg)
	case reflect.TypeFor[core.Principal]():
		return reflect.ValueOf(p)
	case reflect.TypeFor[io.Writer]():
		return reflect.ValueOf(io.Discard)
	case reflect.TypeFor[io.Reader]():
		return reflect.ValueOf(strings.NewReader("target,title,url\n"))
	case reflect.TypeFor[string]():
		return reflect.ValueOf(core.NewID())
	case reflect.TypeFor[[]string]():
		return reflect.ValueOf([]string{core.NewID()})
	case reflect.TypeFor[core.On]():
		return reflect.ValueOf(core.On{Kind: core.OnTask, ID: core.NewID()})
	case reflect.TypeFor[core.NewRequest]():
		return reflect.ValueOf(core.NewRequest{Kind: core.RequestOwner})
	}
	if of.Kind() == reflect.Interface {
		panic(fmt.Sprint("no argument for ", of))
	}
	return reflect.Zero(of)
}

// noAttacks is a content without any list about attacks.
type noAttacks struct{}

func (noAttacks) AttackRecord(cve string) *model.AttackRecord {
	return &model.AttackRecord{ID: cve, Answer: core.AttackNotKnown, Missing: model.AttackNoData}
}
func (noAttacks) AttackSources() ([]model.AttackSource, string) { return nil, model.AttackNoData }
func (noAttacks) Flaw(cve string) (core.Flaw, bool)             { return core.Flaw{ID: cve}, false }
func (noAttacks) SettingsChanged(context.Context) error         { return nil }
