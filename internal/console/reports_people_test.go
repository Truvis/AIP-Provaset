package console

import (
	"context"
	"regexp"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
)

// TestTwoPeopleWithOneName: two people who are called the same keep their own work, in the work
// list and in the filter of the vulnerabilities. And one report for each owner names the
// machines that nobody owns.
func TestTwoPeopleWithOneName(t *testing.T) {
	c := walked(t, 6)
	s, ctx := c.r.parts.services, context.Background()
	p := core.Principal{Kind: core.KindUser, Name: "x", Roles: core.Roles{core.RoleAdmin, core.RoleOperator}, ProofAt: time.Now()}
	people, err := s.Users.List(ctx, p, core.Page{})
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range people.Items {
		if u.Name == "anna" {
			p.ID, p.UserID = u.ID, u.ID
		}
	}
	list, err := s.Vulnerabilities.List(ctx, p, core.VulnFilter{}, 1)
	if err != nil || len(list.Items) < 2 {
		t.Fatalf("%d things, %v", len(list.Items), err)
	}
	for i, name := range []string{"kim1", "kim2"} {
		u, _, err := s.Users.Create(ctx, p, core.NewUser{Name: name, DisplayName: "Kim Lee", Roles: core.Roles{core.RoleOperator}})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Vulnerabilities.Save(ctx, p, list.Items[i].Key, core.VulnChange{Assignee: &core.AssigneeInput{UserID: u.ID}}); err != nil {
			t.Fatal(err)
		}
	}
	_, text, _ := strings.Cut(string(c.page("/reports?type=work&of=work&part=tasks&file=txt", "Kim Lee (kim1)", "Kim Lee (kim2)").body), `class="sheet txt"`)
	text, _, _ = strings.Cut(text, "</pre>")
	if n := len(regexp.MustCompile(`Kim Lee \(kim[12]\), 1 task\b`).FindAllString(text, -1)); n != 2 {
		t.Errorf("%d headings with one task:\n%s", n, text)
	}
	_, own, _ := strings.Cut(text, "Kim Lee (kim1), 1 task")
	own, _, _ = strings.Cut(own, "Kim Lee (kim2)")
	own, _, _ = strings.Cut(own, "Nobody yet")
	if n := len(regexp.MustCompile(`(?m)^(Critical|High|Medium|Low|Info|Not rated)\b`).FindAllString(own, -1)); n != 1 {
		t.Errorf("the first one has %d tasks:\n%s", n, own)
	}
	c.page("/vulnerabilities", "Kim Lee (kim1)", "Kim Lee (kim2)")

	made := c.page("/reports?type=work&on=each", "Report 1 of ").submit("/reports", nil, 303, "/reports")
	made.follow("reports are being made, one for each owner", "One is about the machines without an owner.", "Work list, no owner")
}
