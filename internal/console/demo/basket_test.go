package demo

import (
	"errors"
	"testing"

	"provaset/internal/console/core"
)

// TestBasketOfTheSample: the stand-in keeps the rules that a page has to deal
// with. The basket belongs to one person, takes nothing twice and shows what is
// gone.
func TestBasketOfTheSample(t *testing.T) {
	w, s, ctx, hale := as(t, Options{}, "j.hale")
	basket := func() core.ReportBasket { return must[core.ReportBasket](t)(s.Reports.Basket(ctx, hale)) }
	if b := basket(); len(b.Items) != 3 || len(b.Picks.Findings) != 3 || b.Items[0].Label == b.Items[0].Ref || b.Items[0].Gone {
		t.Fatalf("the basket of the sample: %+v", b)
	}
	if n := must[int](t)(s.Reports.AddToBasket(ctx, hale, core.BasketInput{Kind: core.BasketMachine, Machines: &core.MachineFilter{}})); n != 41 {
		t.Errorf("%d machines are new", n)
	}
	if n := must[int](t)(s.Reports.AddToBasket(ctx, hale, core.BasketInput{Kind: core.BasketMachine, Refs: []string{w.machines[0].ID}})); n != 0 {
		t.Errorf("%d machines are new, and it was there", n)
	}
	delete(w.findingAt, basket().Items[0].Ref)
	if b := basket(); !b.Items[0].Gone {
		t.Errorf("a finding that is gone: %+v", b.Items[0])
	}
	if _, err := s.Reports.Basket(ctx, core.Principal{Kind: core.KindToken, Name: "a program", Roles: core.Roles{core.RoleOperator}}); !errors.Is(err, core.ErrForbidden) {
		t.Errorf("a token has a basket: %v", err)
	}

	// The preview of a report about one finding, and its page.
	d := core.ReportDefinition{Type: core.ReportCustom, Title: "One finding", Formats: []core.ReportFormat{core.FormatMarkdown}, Items: []core.ReportItem{{Section: "technical.findings"}, {Section: core.ReportText, Heading: "Why", Text: "Because."}},
		Picks: core.ReportPicks{Findings: basket().Picks.Findings[1:2]}}
	if size := must[core.ReportSize](t)(s.Reports.PreviewSize(ctx, hale, d)); size.Findings != 1 || size.NotPicked == 0 || !size.Exact || len(size.Sections) != 4 {
		t.Errorf("the preview: %+v", size)
	}
	if o := must[core.ReportOutline](t)(s.Reports.Preview(ctx, hale, d)); len(o.Sections) != 4 || o.Sections[2].Title != "Why" {
		t.Errorf("the outline: %+v", o.Sections)
	}
	if n := must[int](t)(s.Reports.RemoveFromBasket(ctx, hale, "", nil)); n != 44 || len(basket().Items) != 0 {
		t.Errorf("%d entries were taken out", n)
	}
}
