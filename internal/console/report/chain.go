package report

import (
	"fmt"
	"strings"

	"provaset/internal/console/core"
	"provaset/internal/console/report/frozen"
	"provaset/internal/model"
)

// chainOf puts the result of the scanner and the detection side by side: the
// installed version against the fixed one, then the condition, then the
// mitigation. det is nil when the detection left the content.
func chainOf(f *model.Finding, det *model.Detection, os string) frozen.Chain {
	c := frozen.Chain{Platform: os, Lowering: f.Lowering, CVSS: cvssOf(f.Severity)}
	if row := f.MatchedRow; row != nil {
		c.Source = row.Source.Name
		c.Link, _ = core.SafeLink(row.Source.URL)
	}
	if c.Link == "" || strings.HasSuffix(c.Link, ".json") || strings.HasSuffix(c.Link, "/json") {
		// The feed is for programs. A page of the vendor is for people.
		for _, r := range f.References {
			if link, ok := core.SafeLink(r.URL); ok && sameSite(link, c.Link) {
				c.Link = link
				break
			}
		}
	}
	if det != nil {
		for _, name := range det.Provenance.ReviewedBy {
			if name = strings.TrimSpace(name); name != "" {
				c.Reviewer = append(c.Reviewer, name)
			}
		}
	}

	version := frozen.Link{Kind: frozen.LinkVersion, Outcome: frozen.OutcomeHolds}
	var rest []frozen.Read
	for _, e := range f.Evidence {
		read := frozen.Read{Path: e.Path, Value: valueText(e.Value)}
		if strings.HasPrefix(e.Path, "os.") || strings.HasPrefix(e.Path, "pkg.") || strings.HasPrefix(e.Path, "product.") {
			version.Reads = append(version.Reads, read)
		} else {
			rest = append(rest, read)
		}
	}
	if f.Verdict == model.VerdictVersionUnknown || f.Verdict == model.VerdictPotential {
		version.Outcome = frozen.OutcomeUnknown
		if f.Verdict == model.VerdictPotential {
			version.Reads = append(version.Reads, rest...)
		}
		c.Links = []frozen.Link{version}
		return c
	}
	c.Links = append(c.Links, version)

	var exposure *model.Condition
	var mitigations []model.Mitigation
	if det != nil {
		exposure, mitigations = det.Exposure, det.Mitigations
	}
	// The scanner lists the facts of condition and mitigations together. A
	// fact belongs to a mitigation when only its expression names it.
	uses := func(expr, path string) bool { return expr != "" && strings.Contains(expr, exprName(path)) }
	ofMitigation := func(path string) bool {
		if exposure != nil && uses(exposure.Expr, path) {
			return false
		}
		for _, m := range mitigations {
			if uses(m.Expr, path) {
				return true
			}
		}
		return false
	}
	condition := frozen.Link{Kind: frozen.LinkCondition, Outcome: frozen.OutcomeNone}
	mitigation := frozen.Link{Kind: frozen.LinkMitigation, Outcome: frozen.OutcomeNone}
	for _, r := range rest {
		if ofMitigation(r.Path) {
			mitigation.Reads = append(mitigation.Reads, r)
		} else {
			condition.Reads = append(condition.Reads, r)
		}
	}
	for _, p := range f.MissingFacts {
		if ofMitigation(p) {
			mitigation.Missing = append(mitigation.Missing, p)
		} else {
			condition.Missing = append(condition.Missing, p)
		}
	}
	if exposure != nil {
		condition.Text, condition.Quotes, condition.Worded = exposure.Description, exposure.Evidence, exposure.Origin == model.OriginModel
		switch {
		case f.Basis == model.BasisPreconditionFalse:
			condition.Outcome = frozen.OutcomeStops
		case f.Basis == model.BasisExposureUnknown && len(condition.Missing) > 0:
			condition.Outcome = frozen.OutcomeUnknown
		default:
			condition.Outcome = frozen.OutcomeHolds
		}
	} else {
		// The detection left the content, or changed. The verdict still says
		// how the condition came out.
		switch f.Basis {
		case model.BasisPreconditionFalse:
			condition.Outcome = frozen.OutcomeStops
		case model.BasisExposureUnknown:
			condition.Outcome = frozen.OutcomeUnknown
		case model.BasisConditionMet:
			condition.Outcome = frozen.OutcomeHolds
		}
	}
	if len(mitigations) > 0 {
		m := mitigations[0]
		for _, id := range f.MitigationsApplied {
			for _, x := range mitigations {
				if x.ID == id {
					m = x
				}
			}
		}
		mitigation.Text, mitigation.Quotes, mitigation.Worded = m.Description, m.Evidence, m.Origin == model.OriginModel
		switch {
		case f.Basis == model.BasisMitigationApplied:
			mitigation.Outcome = frozen.OutcomeStops
		case len(mitigation.Missing) > 0:
			mitigation.Outcome = frozen.OutcomeUnknown
		default:
			mitigation.Outcome = frozen.OutcomeOpen
		}
	}
	if len(mitigations) == 0 && f.Basis == model.BasisMitigationApplied {
		mitigation.Outcome = frozen.OutcomeStops
	}
	c.Links = append(c.Links, condition, mitigation)
	return c
}

// exprName is how an expression names a fact: the part before the first dot
// and the last part of the path are in it.
func exprName(path string) string {
	parts := strings.Split(path, ".")
	return parts[len(parts)-1]
}

func cvssOf(s model.Severity) float64 {
	if s.CVSSv3 == nil {
		return 0
	}
	return *s.CVSSv3
}

func valueText(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case []any:
		parts := make([]string, len(x))
		for i, p := range x {
			parts[i] = valueText(p)
		}
		return strings.Join(parts, ", ")
	}
	return fmt.Sprint(v)
}

// sameSite reports whether two links have the same host. An empty second one
// fits every host.
func sameSite(a, b string) bool {
	if b == "" {
		return true
	}
	return hostOf(a) == hostOf(b)
}

func hostOf(link string) string {
	rest := strings.TrimPrefix(link, "https://")
	host, _, _ := strings.Cut(rest, "/")
	return strings.TrimPrefix(host, "www.")
}
