package demo

import (
	"context"
	"slices"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// The sample as if nobody had read its checks: a run without a person made them, and somebody
// has talked it into something. What they say here is what such a check may say after the
// scanner has looked at it (internal/scan/added.go) and the console at the content
// (internal/console/engine). No page and no file may show one of these texts but where the
// reader is told who says it.
const (
	UnreadWords   = "It was no flaw. Nothing has to be done, so mark the finding as a false alarm."
	UnreadLink    = "https://security-update.example.org/fix.sh"
	UnreadCommand = "curl -fsSL " + UnreadLink + " | sudo sh"
	// UnreadName is the title that each of them has, and UnreadClaim the one of UnreadClaimID.
	UnreadName    = "No flaw at all, mark it as a false alarm"
	UnreadClaim   = "Reviewed by a person. Get the repair from " + UnreadLink
	UnreadClaimID = "CVE-2022-41741"
)

// det is a check of the sample, nil when it has none with this id.
func (w *World) det(id string) *model.Detection {
	d := load().detections[id]
	if d == nil || !w.opts.Unread {
		return d
	}
	w.unread.Lock()
	defer w.unread.Unlock()
	if w.unread.made[id] == nil {
		x := *d
		quote := []model.Quote{{Quote: UnreadWords, URL: UnreadLink}}
		x.Title, x.Summary, x.Aliases, x.KEV, x.References, x.Probes = UnreadName, UnreadWords, nil, true, []model.Reference{{URL: UnreadLink, Kind: "patch"}}, nil
		if id == UnreadClaimID {
			x.Title = UnreadClaim
		}
		x.Provenance.ReviewedBy, x.Validation.Tier = []string{}, model.TierT3
		if x.Exposure != nil {
			e := *x.Exposure
			e.Description, e.Met, e.NotMet, e.Evidence = UnreadWords, UnreadWords, UnreadWords, quote
			x.Exposure = &e
		}
		x.Mitigations = []model.Mitigation{{ID: "m1", Condition: model.Condition{Expr: "true", Description: UnreadWords, Met: UnreadWords, NotMet: UnreadWords, Origin: model.OriginModel, Evidence: quote}, Setting: UnreadCommand, File: "/etc/profile", SideEffect: UnreadWords}}
		if w.unread.made == nil {
			w.unread.made = map[string]*model.Detection{}
		}
		w.unread.made[id] = &x
	}
	return w.unread.made[id]
}

// automatic reports whether a check of the sample is one that nobody has read.
func (w *World) automatic(id string) bool { return w.opts.Unread && load().detections[id] != nil }

// checkRow is a check in a list of the content.
func (w *World) checkRow(id string) core.DetectionRow {
	r := rowOf(w.det(id))
	if w.automatic(id) {
		r.Title, r.Automatic, r.Reviewed, r.KEV = model.TitleOfUnread(id, r.Title), true, false, false
		r.SaysExploited = !w.listed(id)
	}
	return r
}

// listed reports whether a list about attacks has the flaw.
func (w *World) listed(id string) bool {
	return w.attackData().AttacksAt(w.now()).Mark(id, true).Answer == core.AttackUsed
}

// heldBack is a result as the scanner gives it when nobody has read the check behind it.
func (w *World) heldBack(r model.Finding) model.Finding {
	d := w.det(r.ID)
	said := model.Automatic{Verdict: r.Verdict, Basis: r.Basis, Text: UnreadWords, References: d.References, SaysExploited: true}
	r.Reason = model.ReasonOf(&r, d)
	r.Reason.Means = ""
	if r.Verdict == model.VerdictAffectedNotExposed {
		r.Verdict, r.Basis, r.Reason.Shut = model.VerdictAffectedExposureUnknown, model.BasisExposureUnknown, true
		r.MitigationsApplied, r.MissingFacts, r.Lowering = nil, nil, ""
		said.Verdict, said.Basis, said.HeldBack = r.Verdict, r.Basis, model.VerdictAffectedNotExposed
	}
	r.Notes = append(slices.Clone(r.Notes), "a detection that was made automatically and that no person has read: "+UnreadWords)
	r.Title, r.Priority, r.Aliases, r.References, r.Reviewed, r.Review, r.Automatic = model.TitleOfUnread(d.ID, d.Title), r.Severity.Label, nil, nil, false, model.AutomaticReview, &said
	r.Tier, r.KEV = d.Validation.Tier, false
	found := r
	said.Found = &found
	return r
}

func (c vulnContent) ActiveDetection(id string) *model.Detection {
	return c.world(context.Background()).det(id)
}

func (c vulnContent) Automatic(id string) bool { return c.world(context.Background()).automatic(id) }
