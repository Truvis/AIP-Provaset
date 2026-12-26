package probe

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"provaset/internal/model"
)

// Notes attached to probe findings.
const (
	noteBanner = "Read from an unauthenticated response header. A distribution package can carry a backported fix " +
		"under the same upstream version, and a banner can be changed or hidden. Confirm with a credentialed scan."
	noteInsecureTLS = "The TLS certificate of the target was not verified (lab option)."
)

// hit is what one probe read from a header: a match, with a version inside
// the affected range when the probe has one, or a version outside of it.
type hit struct {
	probe   *model.Probe
	header  string // canonical header name
	value   string // the matched header value, printable and cut to MaxEvidenceLen
	version string // captured version, empty when the probe captures none
	status  int
	url     string
	stopped string // why a redirect was not followed, or empty
}

// evidence are the observations behind a hit.
func (h hit) evidence() []model.FactValue {
	prefix := "probe." + h.probe.ID
	out := []model.FactValue{
		{Path: prefix + ".url", Value: h.probe.Request.Method + " " + h.url},
		{Path: prefix + ".status", Value: h.status},
		{Path: prefix + ".header." + h.header, Value: h.value},
	}
	if h.version != "" {
		out = append(out, model.FactValue{Path: prefix + ".version", Value: h.version})
	}
	return out
}

// match decides one probe from its response. It returns a hit in in when the
// probe matched, and one in out when the header carries a version outside the
// affected range. Both are nil when the header is absent or does not match.
// It returns an error that wraps ErrInconclusive when the header matched and
// the version could not be compared: that is not a miss and must not look
// like one.
func (r *runner) match(pl plan, resp *response) (in, out *hit, err error) {
	p := pl.probe
	var inconclusive error
	for _, value := range resp.header.Values(pl.header) {
		text := value
		if len(text) > MaxMatchLen {
			text = text[:MaxMatchLen]
		}
		m := pl.re.FindStringSubmatch(text)
		if m == nil {
			continue
		}
		version := ""
		if g := p.Match.VersionGroup; g > 0 && g < len(m) {
			version = m[g]
		}
		found := &hit{
			probe:   p,
			header:  pl.header,
			value:   printable(value, MaxEvidenceLen),
			version: printable(version, MaxVersionLen),
			status:  resp.status,
			url:     printable(resp.finalURL, 512),
			stopped: resp.trace.stopped,
		}
		if p.Affected != nil {
			inside, err := r.inRange(p.Affected, version)
			if err != nil {
				if inconclusive == nil {
					inconclusive = err
				}
				continue
			}
			if !inside {
				if out == nil {
					out = found
				}
				continue
			}
		}
		return found, nil, nil
	}
	if inconclusive != nil {
		return nil, nil, inconclusive
	}
	return nil, out, nil
}

// inRange reports whether introduced <= version < fixed. An empty bound is
// open. A version that is empty, too long or not comparable is an error.
func (r *runner) inRange(a *model.ProbeAffected, version string) (bool, error) {
	if version == "" {
		return false, fmt.Errorf("%w: the header matched but the version group captured nothing", ErrInconclusive)
	}
	if len(version) > MaxVersionLen {
		return false, fmt.Errorf("%w: the captured version is longer than %d characters", ErrInconclusive, MaxVersionLen)
	}
	if r.compare == nil {
		return false, fmt.Errorf("%w: no comparator", ErrOptions)
	}
	shown := printable(version, MaxVersionLen)
	if a.Introduced != "" {
		c, err := r.compare(a.Scheme, version, a.Introduced)
		if err != nil {
			return false, fmt.Errorf("%w: version %q against introduced %q: %v", ErrInconclusive, shown, a.Introduced, err)
		}
		if c < 0 {
			return false, nil
		}
	}
	if a.Fixed != "" {
		c, err := r.compare(a.Scheme, version, a.Fixed)
		if err != nil {
			return false, fmt.Errorf("%w: version %q against fixed %q: %v", ErrInconclusive, shown, a.Fixed, err)
		}
		if c >= 0 {
			return false, nil
		}
	}
	return true, nil
}

// finding builds the one finding of a detection from the probes that
// matched. Priority equals the vendor severity: a probe never lowers
// anything.
func (r *runner) finding(det *model.Detection, hits []hit) model.Finding {
	f := model.Finding{
		ID:           det.ID,
		Title:        det.Title,
		Verdict:      model.VerdictPotential,
		Basis:        model.BasisRemoteBanner,
		Confidence:   model.ConfidenceRemoteBanner,
		Severity:     det.Severity,
		Priority:     det.Severity.Label,
		Tier:         det.Validation.Tier,
		KEV:          det.KEV,
		Reviewed:     det.Provenance.Reviewed(),
		Evidence:     []model.FactValue{},
		MissingFacts: []string{},
		References:   det.References,
	}
	if !f.Priority.Valid() {
		f.Priority = model.LevelUnknown
		f.Severity.Label = model.LevelUnknown
	}
	if f.References == nil {
		f.References = []model.Reference{}
	}

	notes := []string{noteBanner}
	if r.insecure && r.base.Scheme == "https" {
		notes = append(notes, noteInsecureTLS)
	}
	for _, h := range hits {
		f.Evidence = append(f.Evidence, h.evidence()...)
		if h.probe.Affected != nil && f.InstalledVersion == "" {
			f.InstalledVersion = h.version
			f.FixedVersion = h.probe.Affected.Fixed
		}
		if h.stopped != "" {
			notes = append(notes, "probe "+h.probe.ID+": "+h.stopped)
		}
	}
	f.Notes = notes
	return f
}

// printable makes hostile text safe to store and show: invalid UTF-8 and
// anything that is not a printable character becomes "?", and the text is
// cut to max characters with "..." appended when something was removed.
func printable(s string, max int) string {
	var b strings.Builder
	n := 0
	for i := 0; i < len(s); {
		if n == max {
			b.WriteString("...")
			break
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		i += size
		if (r == utf8.RuneError && size <= 1) || !unicode.IsPrint(r) {
			r = '?'
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}

// plainASCII reports whether s holds only printable ASCII.
func plainASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}
