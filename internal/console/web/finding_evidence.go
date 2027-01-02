package web

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// "Evidence as a file" is one text about one finding: what was read, the rule, its
// sources with their digests, the day and the version of the content. It is plain text,
// so that it opens everywhere and can be kept for years. Whoever asks for it gets what
// the role may read, and the file names what was left out.

const evidenceWidth = 96

// evidenceText writes the file. Every value goes through core.Visible: text from a
// machine or from a source cannot look like a part of the file.
type evidenceText struct{ strings.Builder }

func (e *evidenceText) head(s string) {
	if e.Len() > 0 {
		e.WriteString("\n\n")
	}
	e.WriteString(s + "\n" + strings.Repeat("-", utf8.RuneCountInString(s)) + "\n")
}

// text writes a paragraph with a margin.
func (e *evidenceText) text(margin int, s string) {
	e.fold(strings.Repeat(" ", margin), strings.Repeat(" ", margin), s)
}

// value writes a name with its value, "" for nothing at all.
func (e *evidenceText) value(name, value string) {
	if value != "" {
		e.fold(fmt.Sprintf("%-20s", name), strings.Repeat(" ", 20), value)
	}
}

func (e *evidenceText) item(s string) { e.fold("- ", "  ", s) }

func (e *evidenceText) fold(first, rest, s string) {
	line, start := first, true
	for _, word := range strings.Fields(core.Visible(s, 4000)) {
		if !start && utf8.RuneCountInString(line)+1+utf8.RuneCountInString(word) > evidenceWidth {
			e.WriteString(line + "\n")
			line, start = rest, true
		}
		if !start {
			line += " "
		}
		line += word
		start = false
	}
	e.WriteString(strings.TrimRight(line, " ") + "\n")
}

func evidenceTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return longDay(t) + ", " + t.UTC().Format("15:04") + " UTC"
}

func (s *Server) findingEvidence(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	text, name, err := s.evidenceOf(r, id)
	if err != nil {
		return err
	}
	sum := sha256.Sum256([]byte(text))
	entry := r.Principal.Entry(r.Now, core.ActionFindingEvidence, core.Object{Kind: "finding", ID: id, Name: name})
	entry.Details = map[string]string{"sha256": hex.EncodeToString(sum[:])}
	if err := s.opts.Services.Audit.Record(r.Context(), entry); err != nil {
		return err
	}
	_, err = io.WriteString(&lazyFile{w: w, contentType: "text/plain; charset=utf-8", name: "provaset-evidence-" + fileWord(name) + "-" + r.Now.UTC().Format(time.DateOnly) + ".txt"}, text)
	return err
}

// fileWord keeps of a name what is safe in the name of a file everywhere.
func fileWord(s string) string {
	s = strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' {
			return r
		}
		return '-'
	}, s)
	for strings.Contains(s, "--") {
		s = strings.ReplaceAll(s, "--", "-")
	}
	return strings.Trim(s[:min(len(s), 80)], "-")
}

// evidenceOf makes the file. name is the flaw and the machine.
func (s *Server) evidenceOf(r *Request, id string) (text, name string, err error) {
	ctx, p, services := r.Context(), r.Principal, s.opts.Services
	page, err := s.findingData(ctx, r, id)
	if err != nil {
		return "", "", err
	}
	f := page.Finding
	name = f.DetectionID + " on " + f.Machine.Name
	var out evidenceText
	var left []string // what is not in the file, and why

	out.head("Evidence for " + core.Visible(name, 200))
	out.text(0, "Made by Provaset "+model.EngineVersion+" on "+evidenceTime(r.Now)+". This is what the console knew then. Everything below was read or worked out by a program, unless it names a person.")

	out.head("The answer")
	out.value("Flaw", f.DetectionID)
	out.value("Name", f.Title)
	out.value("Machine", f.Machine.Name+", "+cmp.Or(f.OS, "system not known"))
	out.value("Answer", shownLabel(page.Shown))
	out.value("In words", page.Head+". "+page.Answer)
	said := ", as the vendor says"
	if f.Unread || f.UnreadRating {
		said = ", as an automatic check says. Not reviewed"
	}
	out.value("Severity", string(f.Severity)+said)
	out.value("Priority", string(f.Priority))
	if page.CVSS != "" {
		out.value("Score", "CVSS "+page.CVSSVersion+", "+page.CVSS+" "+strings.Join(page.Vector, ""))
	}
	out.value("First seen here", evidenceTime(f.FirstSeenAt))
	out.value("Closed here", evidenceTime(f.ClosedAt))
	if x := page.Exception; x != nil {
		out.value("Exception", "In force since "+evidenceTime(f.AcceptedSince)+". It changes how the finding is counted and nothing of what was read.")
	}
	out.value("Number", f.ID)

	out.head("The day and the content")
	at, content := page.Checked, int64(0)
	switch {
	case at != nil:
		content = at.Scan.ContentVersion
		out.value("Read on", evidenceTime(cmp.Or(at.Target.FinishedAt, at.Target.StartedAt, f.LastSeenAt)))
		out.value("Scan", core.NameOfScan(at.Scan, at.Schedule)+", number "+at.Scan.ID)
	default:
		out.value("Read on", evidenceTime(f.LastSeenAt))
		out.value("Scan", "The scan is not kept any more, or is not one of the last ten of this machine.")
	}
	if content > 0 {
		out.value("Content", "Version "+num(content)+" decided. In use today: "+page.Content+".")
	} else {
		out.value("Content", "Which version decided is not known. In use today: "+page.Content+".")
	}
	if !f.UncheckedSince.IsZero() {
		out.value("Since then", "This machine was not checked since "+longDay(f.UncheckedSince)+". The answer is as old as that.")
	}
	if f.NotChecked {
		out.value("Since then", "The last scan of this machine could not evaluate the flaw. "+sentenceEnd(core.Visible(f.NotCheckedReason, 400)))
	}

	out.head("How the answer came about")
	for i, x := range page.Chain {
		mark := ""
		if x.Mark != "" {
			mark = "(" + x.Mark + ") "
		}
		out.fold(itoa(i+1)+". ", "   ", x.Name+". "+mark+strings.TrimSpace(x.State+" "+x.Text))
		if x.End {
			out.text(3, "Answer: "+shownLabel(x.Verdict))
		}
		if x.Pair != nil {
			out.text(3, x.Pair.First+": "+cmp.Or(x.Pair.Installed.all(), "not known")+". "+x.Pair.Second+": "+cmp.Or(x.Pair.Fixed.all(), "no fixed version is known")+".")
		}
		if x.Unread != "" {
			out.text(3, x.Unread)
		}
		if x.Says != "" {
			out.text(3, x.Says)
		}
		if x.Quote != nil {
			out.text(3, "The source says: “"+x.Quote.Text+"” "+x.Quote.URL)
		}
	}
	for _, x := range page.Compare {
		before, after := x.Before, x.After
		if x.Versions != nil {
			before, after = x.Versions.Installed.all(), x.Versions.Fixed.all()
		} else if x.Verdicts {
			before, after = shownLabel(before), shownLabel(after)
		}
		out.item(x.Name + ": before " + cmp.Or(before, "not kept") + ", after " + cmp.Or(after, "not known") + ".")
	}

	out.head("What was read on the machine")
	if page.Result == nil || len(page.Result.Evidence) == 0 {
		out.text(0, "No value is kept with this finding.")
	} else {
		eco := ecosystemOf(page.Machine.OS)
		if row := page.Result.MatchedRow; row != nil {
			eco = row.Ecosystem
		}
		for _, x := range page.Result.Evidence {
			from := readFrom(x.Path, eco)
			if from != "" {
				from = " (from " + from + ")"
			}
			out.item(x.Path + " = " + cmp.Or(strings.TrimSpace(wholeValue(core.FactInWords(x.Path, x.Value))), "none") + from)
		}
	}
	out.head("What could not be read")
	missing := f.MissingFacts
	if page.Result != nil {
		missing = page.Result.MissingFacts
	}
	if len(missing) == 0 {
		out.text(0, "Nothing that the answer needed.")
	}
	for _, x := range missing {
		if why := page.Reasons[x]; why != "" {
			x += ": " + why
		}
		out.item(x)
	}
	if page.Result != nil {
		for _, x := range page.Result.Notes {
			out.item(x)
		}
	}

	if err := s.evidenceRule(r, &out, page); err != nil {
		return "", "", err
	}

	out.head("What is known about attacks")
	out.text(0, page.Attacks.Lead+" "+page.Attacks.Text)
	for _, x := range page.Attacks.Read {
		out.item(x.Text)
	}

	out.head("What the scan wrote down about it")
	switch {
	case at == nil:
		left = append(left, "The lines of the log. The scan that decided is not known.")
	default:
		log, err := services.Logs.Of(ctx, p, at.Scan.ID, at.Target.Position, core.LogQuery{All: true, Detection: f.DetectionID, Limit: core.MaxLogPage})
		switch {
		case errors.Is(err, core.ErrNotFound), errors.Is(err, core.ErrNotImplemented):
			left = append(left, "The lines of the log. They are not kept any more, or the scan is from a version that wrote none.")
		case err != nil:
			return "", "", err
		default:
			for _, l := range log.Lines {
				out.fold(fmt.Sprintf("%6d  ", l.N), "        ", strings.TrimSpace(l.Text+"  "+l.Code))
			}
			if len(log.Lines) == 0 {
				out.text(0, "No line names the flaw.")
			}
			out.text(0, "")
			out.value("Scanner", "Provaset "+log.Run.Engine)
			if log.More {
				left = append(left, "More lines of the log than "+num(len(log.Lines))+". The log has them.")
			}
			if !log.Run.Detail {
				left = append(left, "The single steps of the log. Only the main ones are kept from that day.")
			}
			if log.Run.Dropped > 0 {
				left = append(left, plural(log.Run.Dropped, "One line of the log. It", "%s lines of the log. They")+" did not fit when the scan wrote them.")
			}
		}
	}
	if !p.Roles.Has(core.RoleOperator) {
		left = append(left, "The commands that the scan ran and the paths that it opened. Your account may not read them. An operator can make this file with them.")
	}
	if !p.Roles.Has(core.RoleOperator) && !p.Roles.Has(core.RoleReviewer) {
		left = append(left, "The single comparisons of versions and conditions in the log. Your account may not read them. A reviewer or an operator can.")
	}
	left = append(left, "The content of files. A scan reads values out of them and keeps nothing else.")
	out.head("What is not in this file")
	for _, x := range left {
		out.item(x)
	}
	return out.String(), name, nil
}

// evidenceRule writes the rule and its sources.
func (s *Server) evidenceRule(r *Request, out *evidenceText, page *findingPage) error {
	f, d := page.Finding, page.Detection
	if page.Automatic {
		d = core.PlainDetection(d)
	}
	row := (*model.Row)(nil)
	if page.Result != nil {
		if row = page.Result.MatchedRow; row == nil && page.Result.Origin != nil {
			row = page.Result.Origin.Row
		}
	}
	out.head("The rule")
	if row != nil {
		what := "says that no fixed version exists"
		switch {
		case row.Status == model.StatusNotAffected:
			what = "says that the package is not affected"
		case row.Fixed != "":
			what = "says that the flaw is fixed in " + row.Fixed
		}
		out.value("Version", whoSaysRow(page.Result, row)+" "+what+", for "+row.Package+" on "+rowSystem(row, page.Machine.OS)+".")
		out.value("", "")
	}
	switch {
	case f.Origin == core.OriginFeed:
		out.value("Made by", "Version data of a vendor. There is no condition: the answer rests on the version alone.")
		out.value("Read by a person", cmp.Or(map[bool]string{true: "The batch was approved by " + f.ApprovedBy + ". Nobody read this row on its own."}[f.ApprovedBy != ""], "No"))
		out.value("SHA-256", cmp.Or(f.DetectionSHA256, "not known")+" (of the rows that decided)")
	case d == nil:
		out.value("Detection", "It is no longer in the content, so its conditions cannot be shown.")
		out.value("SHA-256", cmp.Or(f.DetectionSHA256, "not known")+" (of the detection that decided)")
	default:
		detail, err := s.opts.Services.Content.Detection(r.Context(), r.Principal, f.DetectionID)
		if err != nil && !errors.Is(err, core.ErrNotFound) {
			return err
		}
		out.value("SHA-256", cmp.Or(f.DetectionSHA256, "not known")+" (of the detection that decided)")
		switch {
		case f.DetectionSHA256 != "" && f.DetectionSHA256 == detail.SHA256:
			out.value("", "The detection is the same today. Its conditions are below.")
		case f.DetectionSHA256 != "" && detail.SHA256 != "":
			out.value("", "The detection has changed since. Below stands the one of today, with the SHA-256 "+detail.SHA256+".")
		default:
			out.value("", "Below stands the detection of today. Whether it has changed since is not known.")
		}
		if page.Automatic {
			out.value("Made", core.AutomaticDetection)
		}
		out.value("Read by a person", cmp.Or(strings.Join(slices.DeleteFunc(slices.Clone(d.Provenance.ReviewedBy), func(n string) bool { return strings.TrimSpace(n) == "" }), ", "), "No person yet"))
		lab := map[bool]string{true: "Yes, on vulnerable, fixed and switched-off machines", false: "No"}[f.Tier == model.TierT1]
		if page.Automatic { // its tier says that nobody has looked at the proof, and not that there is none
			lab = "The program that made it says on which machines it tried it: " + cmp.Or(core.Visible(strings.Join(d.Validation.Fixtures, ", "), 600), "none is named")
		}
		out.value("Lab test", lab)
		if d.Exposure != nil {
			out.condition("Condition", d.Exposure)
		} else {
			out.value("Condition", "None. Who has an affected version is exposed.")
		}
		for _, m := range d.Mitigations {
			if page.Automatic {
				out.value("What prevents it", core.UnreadHelp+".")
				break
			}
			out.condition("What prevents it", &m.Condition)
		}
	}

	out.head("Sources")
	n := 0
	source := func(address, sum string, read time.Time, more string) {
		n++
		out.fold(itoa(n)+". ", "   ", address)
		out.text(3, "SHA-256 "+cmp.Or(sum, "not known for this source"))
		when := "The day on which it was read is not known."
		if !read.IsZero() {
			when = "Read on " + evidenceTime(read) + "."
		}
		out.text(3, strings.TrimSpace(more+" "+when))
	}
	if d != nil && f.Origin != core.OriginFeed {
		more := map[bool]string{true: byTheCheck}[page.Result.Unread()]
		for _, x := range d.Provenance.Sources {
			source(x.URL, x.SHA256, x.FetchedAt, more)
		}
	}
	if row != nil && row.Source.URL != "" && !(d != nil && slices.ContainsFunc(d.Provenance.Sources, func(x model.SourceRef) bool { return x.URL == row.Source.URL })) {
		status, err := s.opts.Services.Content.Status(r.Context(), r.Principal)
		if err != nil && !errors.Is(err, core.ErrNotImplemented) {
			return err
		}
		read := feedReadAt(status.Info.Bundles, page.Result)
		if f.Origin != core.OriginFeed {
			read = time.Time{}
		}
		more := feedName(row) + ", licence " + cmp.Or(row.Source.Licence, "unstated") + "."
		if page.Result.Unread() {
			more = byTheCheck
		}
		source(row.Source.URL, "", read, more)
	}
	if n == 0 {
		out.text(0, "No source is kept with this answer.")
	} else {
		out.text(0, "A SHA-256 is that of the document on the day on which it was read. The page can have changed since.")
	}
	return nil
}

// byTheCheck stands at a source of a check that no person has read.
const byTheCheck = "Named by the check alone."

func (e *evidenceText) condition(name string, c *model.Condition) {
	e.value(name, c.Description)
	e.value("", "Rule: "+c.Expr)
	for _, q := range c.Evidence {
		e.value("", "The source says: “"+q.Quote+"” "+q.URL)
	}
	if c.Origin == model.OriginModel {
		e.value("", "The words of the condition are those of its author. The vendor did not write them.")
	}
}

// shownLabel is the word of the partial "verdict".
func shownLabel(s string) string {
	switch x := core.FindingState(s); x {
	case core.FindingAccepted, core.FindingFalseAlarm, core.FindingResolved, core.FindingRetired:
		return core.StatusLabel(x)
	}
	return core.VerdictLabel(model.Verdict(s))
}

// all is the version as one text.
func (v Version) all() string { return v.Same + v.Rest }

// wholeValue writes a value without shortening it as a page does.
func wholeValue(v any) string {
	switch v := v.(type) {
	case []any:
		out := make([]string, len(v))
		for i, x := range v {
			out[i] = fmt.Sprint(x)
		}
		return strings.Join(out, " ")
	case []string:
		return strings.Join(v, " ")
	case nil:
		return ""
	}
	return fmt.Sprint(v)
}
