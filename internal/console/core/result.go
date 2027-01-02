package core

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"

	"provaset/internal/model"
)

// The result of the scanner behind a finding is about a kilobyte of JSON. With
// version data there are thousands of them for one machine, and nearly all of
// it is the same again and again. So the result of a row is kept in two parts:
//
//   - its shape: the package, its versions, the row and the evidence. Every
//     flaw of one package on one machine has the same one.
//   - its text: title, severity, references and what is known about its use.
//     It belongs to the flaw and is the same on all machines.
//
// Results of detections are kept whole.

// ResultText is what a result says about the flaw itself.
type ResultText struct {
	Severity   model.Severity    `json:"severity"`
	References []model.Reference `json:"references"`
	Exploited  *model.Exploited  `json:"exploited,omitempty"`
	// ThreatReports are the links of docs/INTEL.md. A database of version 1 has
	// none.
	ThreatReports []model.ThreatReport `json:"threat_reports,omitempty"`
}

// flawID stands for the id of the flaw in a shape.
const flawID = "{id}"

// Splits reports whether a result can be kept in two parts and be put together
// again without a loss.
func Splits(f *model.Finding) bool {
	return f != nil && f.Kind == model.FindingRows && f.Priority == f.Severity.Label && f.KEV == (f.Exploited != nil) && f.ID != "" && !strings.Contains(f.ID, "{") && len(f.References) > 0
}

// TextOf is what a result says about its flaw. The title goes with it.
func TextOf(f *model.Finding) ResultText {
	return ResultText{Severity: f.Severity, References: append([]model.Reference{}, f.References[1:]...), Exploited: f.Exploited, ThreatReports: f.ThreatReports}
}

// ShapeOf is what a result says about the package and the machine.
func ShapeOf(f *model.Finding) model.Finding {
	s := *f
	s.Normalize()
	// Whether the thing is in use is of the machine and of the flaw. It is kept beside both.
	s.ID, s.Title, s.Severity, s.Priority, s.KEV, s.Exploited, s.ThreatReports, s.InUse, s.Applies = "", "", model.Severity{}, "", false, nil, nil, nil, nil
	first := f.References[0]
	first.URL = strings.ReplaceAll(first.URL, f.ID, flawID)
	s.References = []model.Reference{first}
	if f.MatchedRow != nil {
		row := *f.MatchedRow
		row.Source.URL = strings.ReplaceAll(row.Source.URL, f.ID, flawID)
		s.MatchedRow = &row
	}
	return s
}

// JoinResult puts the parts together again.
func JoinResult(id, title string, kev bool, shape model.Finding, text ResultText) *model.Finding {
	f := shape
	f.ID, f.Title, f.Severity, f.Priority, f.Exploited, f.ThreatReports, f.KEV = id, title, text.Severity, text.Severity.Label, text.Exploited, text.ThreatReports, kev
	f.References = nil
	for _, r := range shape.References {
		r.URL = strings.ReplaceAll(r.URL, flawID, id)
		f.References = append(f.References, r)
	}
	f.References = append(f.References, text.References...)
	if f.MatchedRow != nil {
		row := *f.MatchedRow
		row.Source.URL = strings.ReplaceAll(row.Source.URL, flawID, id)
		f.MatchedRow = &row
	}
	f.Normalize()
	return &f
}

// ShapeKey tells results of one scan apart without looking into them. The
// evidence of a package is one list that all of its flaws share.
type ShapeKey struct {
	digest, pkg, installed, review, notes string
	verdict                               model.Verdict
	evidence                              *model.FactValue
}

// KeyOfShape returns the key of a result. ok is false when only the shape
// itself can tell.
func KeyOfShape(f *model.Finding) (key ShapeKey, ok bool) {
	// What was tried belongs to single flaws of a package, and the others share its evidence.
	if f.Origin == nil || f.Origin.Digest == "" || len(f.Evidence) == 0 || len(f.Tried) > 0 {
		return key, false
	}
	return ShapeKey{digest: f.Origin.Digest, pkg: f.Package, installed: f.InstalledVersion, review: f.Review, notes: strings.Join(f.Notes, "\n"), verdict: f.Verdict, evidence: &f.Evidence[0]}, true
}

// The report of a scan is stored in the same way, because the one of 500
// machines with 5,000 findings each has 3 GB. It is a gzip file of JSON values
// one after the other: storedHead, the texts of all flaws by id, a storedTarget
// for each machine, and storedEnd. ReportPacker writes it and WriteScanReport
// makes the report of internal/scan from it again, to the byte.
type storedHead struct {
	Format int          `json:"format"`
	Report model.Report `json:"report"` // without targets and summary
}

type storedText struct {
	Title string     `json:"title"`
	KEV   bool       `json:"kev,omitempty"`
	Text  ResultText `json:"text"`
}

type storedTarget struct {
	// Target has only the findings that cannot be split.
	Target *model.TargetReport `json:"target"`
	Shapes []model.Finding     `json:"shapes,omitempty"`
	Rows   []storedRow         `json:"rows,omitempty"`
	Uses   []model.Use         `json:"uses,omitempty"`
	// Answers are the different answers to whether a flaw applies.
	Answers []model.Applies `json:"answers,omitempty"`
}

// storedRow is an id, the place of its shape, and one more than the places of its use and of
// its answer. 0 is a finding that says nothing about it.
type storedRow struct {
	id     string
	shape  int
	use    int
	answer int
}

func (r storedRow) MarshalJSON() ([]byte, error) {
	switch {
	case r.answer != 0:
		return json.Marshal([]any{r.id, r.shape, r.use, r.answer})
	case r.use != 0:
		return json.Marshal([]any{r.id, r.shape, r.use})
	}
	return json.Marshal([]any{r.id, r.shape})
}

func (r *storedRow) UnmarshalJSON(data []byte) error {
	return json.Unmarshal(data, &[]any{&r.id, &r.shape, &r.use, &r.answer})
}

type storedEnd struct {
	Summary *model.Summary `json:"summary"`
}

const storedFormat = 1

// ReportPacker collects the machines of one scan until its end.
type ReportPacker struct {
	mu      sync.Mutex
	texts   map[string]storedText
	targets map[int]packedTarget
}

type packedTarget struct {
	data   []byte
	failed string
	counts model.Counts
}

// Add packs the entry of a machine at its place in the scan. An entry that is
// there already is replaced.
func (p *ReportPacker) Add(position int, tr model.TargetReport) error {
	one := model.Report{Targets: []model.TargetReport{tr}}
	one.Normalize()
	tr = one.Targets[0]
	stored := storedTarget{Target: &tr}
	whole := []model.Finding{}
	keys, digests, uses, answers := map[ShapeKey]int{}, map[string]int{}, map[model.Use]int{}, map[string]int{}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.texts == nil {
		p.texts, p.targets = map[string]storedText{}, map[int]packedTarget{}
	}
	for i := range tr.Findings {
		f := &tr.Findings[i]
		if !Splits(f) {
			whole = append(whole, *f)
			continue
		}
		// The flaw reads the same on every machine, unless the content changed
		// in the middle, which no scan sees.
		text, known := p.texts[f.ID]
		if !known {
			text = storedText{Title: f.Title, KEV: f.KEV, Text: TextOf(f)}
			p.texts[f.ID] = text
		} else if text.Title != f.Title || !sameText(text.Text, f) {
			whole = append(whole, *f)
			continue
		}
		key, quick := KeyOfShape(f)
		place, known := keys[key]
		if !quick || !known {
			shape := ShapeOf(f)
			data, err := json.Marshal(shape)
			if err != nil {
				return err
			}
			if place, known = digests[string(data)]; !known {
				place = len(stored.Shapes)
				digests[string(data)] = place
				stored.Shapes = append(stored.Shapes, shape)
			}
			if quick {
				keys[key] = place
			}
		}
		row := storedRow{id: f.ID, shape: place}
		if u := f.InUse; u != nil {
			if row.use = uses[*u]; row.use == 0 {
				stored.Uses = append(stored.Uses, *u)
				row.use = len(stored.Uses)
				uses[*u] = row.use
			}
		}
		if a := f.Applies; a != nil {
			key := AppliesKey(a)
			if row.answer = answers[key]; row.answer == 0 {
				stored.Answers = append(stored.Answers, *a)
				row.answer = len(stored.Answers)
				answers[key] = row.answer
			}
		}
		stored.Rows = append(stored.Rows, row)
	}
	tr.Findings = whole
	data, err := json.Marshal(stored)
	if err != nil {
		return err
	}
	var b bytes.Buffer
	z, _ := gzip.NewWriterLevel(&b, gzip.BestSpeed)
	if _, err := z.Write(data); err != nil {
		return err
	}
	if err := z.Close(); err != nil {
		return err
	}
	p.targets[position] = packedTarget{b.Bytes(), tr.Error, tr.Counts}
	return nil
}

// AppliesKey is the same for two equal answers.
func AppliesKey(a *model.Applies) string {
	return string(a.Answer) + "\n" + a.Why + "\n" + a.Needs + "\n" + PackTakes(a.Takes)
}

// PackTakes writes the ids of conditions in one line: a space between two that are both
// needed, and a bar between two of which one is enough. No id has either of them.
func PackTakes(takes [][]string) string {
	out := make([]string, len(takes))
	for i, names := range takes {
		out[i] = strings.Join(names, "|")
	}
	return strings.Join(out, " ")
}

// UnpackTakes reads what PackTakes has written.
func UnpackTakes(s string) (takes [][]string) {
	for _, names := range strings.Fields(s) {
		takes = append(takes, strings.Split(names, "|"))
	}
	return takes
}

func sameText(t ResultText, f *model.Finding) bool {
	a, b := t.Severity, f.Severity
	return a.Label == b.Label && a.Vector == b.Vector && (a.CVSSv3 == nil) == (b.CVSSv3 == nil) && (a.CVSSv3 == nil || *a.CVSSv3 == *b.CVSSv3) && slices.Equal(t.References, f.References[1:]) &&
		slices.EqualFunc(t.ThreatReports, f.ThreatReports, func(a, b model.ThreatReport) bool {
			return a.Publisher == b.Publisher && a.Report == b.Report && a.ReadAt.Equal(b.ReadAt)
		})
}

// Remove takes a machine out again.
func (p *ReportPacker) Remove(position int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.targets, position)
}

// Len is the number of machines.
func (p *ReportPacker) Len() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.targets)
}

// Pack writes the stored form. head is the report without its targets.
func (p *ReportPacker) Pack(head model.Report) ([]byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	head.Targets = []model.TargetReport{}
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	enc := json.NewEncoder(z)
	if err := errors.Join(enc.Encode(storedHead{storedFormat, head}), enc.Encode(p.texts)); err != nil {
		return nil, err
	}
	places := make([]int, 0, len(p.targets))
	for i := range p.targets {
		places = append(places, i)
	}
	slices.Sort(places)
	for _, i := range places {
		t := p.targets[i]
		in, err := gzip.NewReader(bytes.NewReader(t.data))
		if err != nil {
			return nil, err
		}
		if _, err := io.Copy(z, in); err != nil {
			return nil, err
		}
		head.Targets = append(head.Targets, model.TargetReport{Error: t.failed, Counts: t.counts})
	}
	head.Tally()
	if err := enc.Encode(storedEnd{&head.Summary}); err != nil {
		return nil, err
	}
	err := z.Close()
	return b.Bytes(), err
}

// WriteScanReport writes the report of a scan from its stored form, one
// machine after the other.
func WriteScanReport(w io.Writer, packed []byte) error {
	damaged := func(err error) error { return fmt.Errorf("the stored report of the scan is damaged: %w", err) }
	z, err := gzip.NewReader(bytes.NewReader(packed))
	if err != nil {
		return damaged(err)
	}
	dec := json.NewDecoder(z)
	var head storedHead
	var texts map[string]storedText
	if err := errors.Join(dec.Decode(&head), dec.Decode(&texts)); err != nil {
		return damaged(err)
	}
	if head.Format != storedFormat {
		return damaged(fmt.Errorf("format %d", head.Format))
	}
	const mark = `"targets":[]`
	head.Report.Normalize()
	data, err := json.Marshal(&head.Report)
	if err != nil {
		return err
	}
	before, _, ok := bytes.Cut(data, []byte(mark))
	if !ok {
		return errors.New("the form of the scan report has changed")
	}
	out := bufio.NewWriter(w)
	out.Write(before)
	out.WriteString(mark[:len(mark)-1])
	for i := 0; ; i++ {
		var x struct {
			storedTarget
			storedEnd
		}
		if err := dec.Decode(&x); err != nil {
			return damaged(err)
		}
		if x.Target == nil {
			if x.Summary == nil {
				return damaged(errors.New("a part is missing"))
			}
			summary, err := json.Marshal(x.Summary)
			if err != nil {
				return err
			}
			out.WriteString(`],"summary":`)
			out.Write(summary)
			out.WriteString("}")
			return out.Flush()
		}
		for _, r := range x.Rows {
			text, known := texts[r.id]
			if !known || r.shape < 0 || r.shape >= len(x.Shapes) || r.use < 0 || r.use > len(x.Uses) || r.answer < 0 || r.answer > len(x.Answers) {
				return damaged(fmt.Errorf("a part of %s is missing", r.id))
			}
			f := JoinResult(r.id, text.Title, text.KEV, x.Shapes[r.shape], text.Text)
			if r.use > 0 {
				f.InUse = &x.Uses[r.use-1]
			}
			if r.answer > 0 {
				f.Applies = &x.Answers[r.answer-1]
			}
			x.Target.Findings = append(x.Target.Findings, *f)
		}
		slices.SortStableFunc(x.Target.Findings, func(a, b model.Finding) int { return strings.Compare(a.ID, b.ID) })
		data, err := json.Marshal(x.Target)
		if err != nil {
			return err
		}
		if i > 0 {
			out.WriteByte(',')
		}
		if _, err := out.Write(data); err != nil {
			return err
		}
	}
}
