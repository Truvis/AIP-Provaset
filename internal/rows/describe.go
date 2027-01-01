package rows

import "provaset/internal/model"

// Describe adds to a finding what the meta files and the catalogue of known
// exploited flaws say about its CVE: title, severity, references and the mark.
// It is for findings about something else than packages, such as Windows itself.
func (d *Data) Describe(f *model.Finding) {
	id, ok := ParseCVE(f.ID)
	if d == nil || !ok {
		return
	}
	if m, ok := d.meta[id.Year()]; ok {
		if v, ok := m.file.meta[id]; ok {
			f.Title, f.Severity = v.Title, v.Severity
			f.Priority = f.Severity.Label
			f.References = append(f.References, v.References...)
		}
	}
	if k, ok := d.kev[id]; ok {
		f.KEV, f.Exploited = true, k.report()
	}
}
