package rows

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"strings"

	"provaset/internal/model"
)

const (
	maxNoteWords   = 300 // the longest quote
	maxHintText    = 200
	maxNoteEntries = 50 // of one kind for one flaw
)

// notesDoc is the file with our own claims about attacks (SPEC section 7.4).
// Each names its source. The program that writes it has compared the words with
// the page, and a person reads the file before it is signed.
type notesDoc struct {
	header
	Publisher string `json:"publisher"`
	Notes     []note `json:"notes"`
}

type note struct {
	ID         string          `json:"id"`
	Statements []noteStatement `json:"statements"`
	Looked     []noteStatement `json:"looked"`
	Techniques []noteTechnique `json:"techniques"`
	Hints      []noteHint      `json:"hints"`
	Named      []noteName      `json:"named"`
}

type noteReview struct {
	By         string `json:"by"`
	ReadOn     string `json:"read_on"`
	ReviewedBy string `json:"reviewed_by"`
	ReviewedOn string `json:"reviewed_on"`
}

type noteSource struct {
	Publisher string `json:"publisher"`
	URL       string `json:"url"`
	Published string `json:"published"`
	Words     string `json:"words"`
	noteReview
}

type noteStatement struct {
	noteSource
	Hand       model.Hand `json:"hand"`
	Signal     string     `json:"signal"`
	Title      string     `json:"title"`
	Observed   string     `json:"observed"`
	Ransomware bool       `json:"ransomware"`
}

type noteTechnique struct {
	ID   string `json:"id"`
	Role string `json:"role"`
	Why  string `json:"why"`
	noteReview
}

type noteHint struct {
	Text   string   `json:"text"`
	LookIn []string `json:"look_in"`
	noteSource
}

type noteName struct {
	Kind     string `json:"kind"`
	Name     string `json:"name"`
	Says     string `json:"says"`
	AttackID string `json:"attack_id"`
	noteSource
}

// parseNotes reads the claims. As with the links, one bad entry makes the whole
// file a bad one.
func (f *File) parseNotes(raw []byte) error {
	var doc notesDoc
	if err := json.Unmarshal(raw, &doc, strict); err != nil {
		return err
	}
	if err := f.checkHeader(doc.header); err != nil {
		return err
	}
	switch {
	case string(doc.Ecosystem)+string(doc.PackageKind) != "" || doc.Subscription != nil || doc.header.Published != nil:
		return errors.New("notes have no ecosystem, package_kind, subscription or published")
	case doc.Publisher != publisherOf[model.FeedNotes]:
		return errors.New("the publisher of the notes is another one")
	case len(doc.Notes) != f.Entry.Records:
		return fmt.Errorf("the file has %d notes, the index says %d", len(doc.Notes), f.Entry.Records)
	}
	f.notes = make(map[ID]*note, len(doc.Notes))
	last := ""
	for i := range doc.Notes {
		n := &doc.Notes[i]
		id, ok := ParseCVE(n.ID)
		if !ok {
			return fmt.Errorf("note %d: %q is not a CVE id", i, clip(n.ID, 40))
		}
		if n.ID <= last {
			return fmt.Errorf("note %d: notes are in ascending order of id, and none stands twice", i)
		}
		last = n.ID
		if err := n.check(); err != nil {
			return fmt.Errorf("%s: %w", n.ID, err)
		}
		f.notes[id] = n
	}
	return nil
}

func (n *note) check() error {
	total := 0
	for _, k := range []int{len(n.Statements), len(n.Looked), len(n.Techniques), len(n.Hints), len(n.Named)} {
		if total += k; k > maxNoteEntries {
			return fmt.Errorf("more than %d entries of one kind", maxNoteEntries)
		}
	}
	if total == 0 {
		return errors.New("the note says nothing")
	}
	for _, s := range slices.Concat(n.Statements, n.Looked) {
		if err := s.source(); err != nil {
			return err
		}
		if err := shortText("title", s.Title, 300, false); err != nil {
			return err
		}
		if !validDate(s.Published) || s.Observed != "" && !validMonthOrDate(s.Observed) {
			return errors.New("a statement has no day, or a day has another form")
		}
		if s.ReviewedBy == "" {
			return errors.New("a statement about attacks that no person has read")
		}
	}
	for _, s := range n.Statements {
		if !slices.Contains([]model.Hand{model.HandFirst, model.HandReport, model.HandAuthority, model.HandRepeated}, s.Hand) || !slices.Contains(model.AttackSignals(), s.Signal) {
			return errors.New("the hand or the signal of a statement is not known")
		}
	}
	for _, s := range n.Looked {
		if s.Hand != "" || s.Signal != "" || s.Ransomware || s.Observed != "" {
			return errors.New("who looked and saw nothing has no hand, signal, ransomware or observed")
		}
	}
	for _, t := range n.Techniques {
		if err := errors.Join(t.review(), shortText("why", t.Why, maxNoteWords, true)); err != nil {
			return err
		}
		if !validTechnique(t.ID) || !slices.Contains(model.AttackRoles(), t.Role) {
			return errors.New("a technique or its role has another form")
		}
	}
	for _, h := range n.Hints {
		if err := errors.Join(h.source(), shortText("text", h.Text, maxHintText, true)); err != nil {
			return err
		}
		if len(h.LookIn) < 1 || len(h.LookIn) > 10 || slices.ContainsFunc(h.LookIn, func(s string) bool { return shortText("", s, 150, true) != nil }) {
			return errors.New("look_in is not a list of 1 to 10 short texts")
		}
	}
	for _, x := range n.Named {
		if err := errors.Join(x.source(), shortText("name", x.Name, 100, true)); err != nil {
			return err
		}
		if !slices.Contains(model.AttackNameKinds(), x.Kind) || !slices.Contains(model.AttackNameVerbs(), x.Says) || !validDate(x.Published) || len(x.AttackID) > 10 || x.AttackID != "" && !validPackage(x.AttackID) {
			return errors.New("the kind, the verb, the day or the ATT&CK id of a name has another form")
		}
		if x.ReviewedBy == "" {
			return errors.New("the name of an attacker whose source no person has read")
		}
	}
	return nil
}

func (r noteReview) review() error {
	switch {
	case r.By != model.MadeByAgent && r.By != model.MadeByPerson:
		return errors.New("by is not agent or person")
	case !validDate(r.ReadOn):
		return errors.New("read_on is not a day")
	case (r.ReviewedBy == "") != (r.ReviewedOn == "") || r.ReviewedOn != "" && !validDate(r.ReviewedOn):
		return errors.New("reviewed_by and reviewed_on belong together")
	case r.ReviewedBy != "":
		return shortText("reviewed_by", r.ReviewedBy, 100, true)
	}
	return nil
}

func (s noteSource) source() error {
	if err := errors.Join(s.review(), shortText("publisher", s.Publisher, 100, true), shortText("words", s.Words, maxNoteWords, false)); err != nil {
		return err
	}
	if !strings.HasPrefix(s.URL, "https://") || !validProof(s.URL) {
		return errors.New("the address of a source is not an https address")
	}
	if s.Published != "" && !validDate(s.Published) {
		return errors.New("published is not a day")
	}
	return nil
}

func (r noteReview) model() model.AttackReview {
	return model.AttackReview{By: r.By, ReadOn: r.ReadOn, ReviewedBy: r.ReviewedBy, ReviewedOn: r.ReviewedOn}
}

func (s noteStatement) model() model.AttackStatement {
	out := model.AttackStatement{Feed: model.FeedNotes, Publisher: s.Publisher, Hand: s.Hand, Signal: s.Signal, URL: s.URL, Title: s.Title, Published: s.Published, Observed: s.Observed, Words: s.Words, AttackReview: s.noteReview.model()}
	if s.Ransomware {
		out.Ransomware = model.RansomwareKnown
	}
	return out
}

// uses reports whether the note has a statement that attackers use the flaw. One
// that only repeats another one says nothing of its own.
func (n *note) uses() bool {
	return slices.ContainsFunc(n.Statements, func(s noteStatement) bool { return s.Hand != model.HandRepeated })
}

// into adds the note to a record.
func (n *note) into(r *model.AttackRecord) {
	for _, s := range n.Statements {
		if s.Hand == model.HandRepeated {
			r.Repeated = append(r.Repeated, s.model())
		} else {
			r.Statements = append(r.Statements, s.model())
		}
	}
	for _, s := range n.Looked {
		r.Looked = append(r.Looked, s.model())
	}
	for _, t := range n.Techniques {
		r.Techniques = append(r.Techniques, model.AttackTechnique{ID: t.ID, Role: t.Role, Why: t.Why, Feed: model.FeedNotes, AttackReview: t.model()})
	}
	for _, h := range n.Hints {
		r.Hints = append(r.Hints, model.AttackHint{Text: h.Text, LookIn: h.LookIn, Publisher: h.Publisher, URL: h.URL, Words: h.Words, AttackReview: h.model()})
	}
	for _, x := range n.Named {
		r.Named = append(r.Named, model.AttackName{Kind: x.Kind, Name: x.Name, Says: x.Says, Publisher: x.Publisher, URL: x.URL, Published: x.Published, Words: x.Words, AttackID: x.AttackID, AttackReview: x.model()})
	}
	// The newest name first: an old one says little about today.
	slices.SortStableFunc(r.Named, func(a, b model.AttackName) int { return strings.Compare(b.Published, a.Published) })
}
