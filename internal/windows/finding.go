package windows

import (
	"slices"
	"time"

	"provaset/internal/model"
)

// Path is where a content set would hold the file.
func (f *File) Path() string { return "rows/" + f.Distro + "-" + f.Release + ".jsonl.gz" }

// Findings writes the affected and the open CVEs of a result as findings. Title,
// severity and the mark of a known exploited flaw are missing: they are in other
// files (rows.Data.Describe).
func (f *File) Findings(r *Result, os *model.OSFact) []*model.Finding {
	evidence := []model.FactValue{{Path: "os.version_id", Value: os.VersionID}, {Path: "os.build", Value: os.Build}, {Path: "os.installation", Value: os.Installation}, {Path: "os.arch", Value: os.Arch}}
	base := func(id string) *model.Finding {
		return &model.Finding{
			ID: id, Title: id, Kind: model.FindingRows, Confidence: model.ConfidenceLocal,
			Severity: model.Severity{Label: model.LevelUnknown}, Priority: model.LevelUnknown, Tier: model.TierT2,
			Review:  "feed data, no one approved the batch",
			Package: "windows", InstalledVersion: os.Build, Evidence: evidence,
			References: []model.Reference{{URL: model.BundleURL(f.URL, id), Kind: model.RefTracker}},
		}
	}
	var out []*model.Finding
	for _, h := range r.Affected {
		e := base(h.ID.String())
		e.Verdict, e.Basis = model.VerdictExposed, model.BasisUnconditional
		if h.Why == "" {
			e.FixedVersion = h.Fixed.String()
		}
		e.Affected = []model.AffectedPackage{{Source: "windows", Ecosystem: model.EcosystemWindows, Package: "windows", InstalledVersion: os.Build, FixedVersion: e.FixedVersion}}
		e.Notes = append(e.Notes, remedy(h))
		if r.RestartDue {
			e.Notes = append(e.Notes, "an update is installed and waits for a restart. It may hold this repair. Restart the machine and scan again")
		}
		if step := needsStep(e.ID); step != "" {
			e.Notes = append(e.Notes, step)
		}
		if h.Setting {
			e.Evidence, e.Basis = append(slices.Clone(evidence), h.Evidence...), model.BasisConditionMet
			e.Reason.Read = h.Why
		}
		e.Normalize()
		out = append(out, e)
	}
	for _, o := range r.Unknown {
		e := base(o.ID.String())
		e.Verdict, e.Basis, e.FixedVersion = model.VerdictVersionUnknown, model.BasisUndetermined, o.Fixed
		e.Notes = append(e.Notes, o.Why)
		e.Normalize()
		out = append(out, e)
	}
	return out
}

func remedy(h Hit) string {
	if h.Setting {
		return h.Why
	}
	if h.Why != "" {
		return h.Why + ". Install the newest cumulative update, and restart"
	}
	if t, err := time.Parse("2006-01", h.Month); err == nil {
		return "Install the cumulative update of " + t.Format("January 2006") + " or a later one, and restart. The build must be " + h.Fixed.String() + " or higher"
	}
	return "Install the newest cumulative update, and restart. The build must be " + h.Fixed.String() + " or higher"
}
