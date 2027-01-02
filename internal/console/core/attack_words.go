package core

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"provaset/internal/model"
)

// The sentences about attacks. They follow from the record by fixed rules, so
// that no page says more than a source does. Never "not exploited", "safe" or "no
// threat": TestAttackWordsAreHonest looks for these in every sentence.

// NewAttackRecord puts the sentences beside a record. vector is the CVSS vector
// of the flaw, "" when nobody knows it.
func NewAttackRecord(r *model.AttackRecord, vector string) AttackRecord {
	return AttackRecord{AttackRecord: *r, Sentence: AttackSentence(r), Need: AttackerNeeds(vector), Timeline: r.Timeline()}
}

// AttackLabel is an answer in a few words, for a list.
func AttackLabel(a Attack) string {
	switch a {
	case AttackUsed:
		return "Used in attacks"
	case AttackCodePublic:
		return "Exploit code public"
	case AttackNoReport:
		return "No report found"
	}
	return "Not known"
}

// AttackMeaning says what an answer means and what it does not.
func AttackMeaning(a Attack) string {
	switch a {
	case AttackUsed:
		return "At least one source says that attackers use the flaw. It does not say that you were attacked"
	case AttackCodePublic:
		return "Code exists, and the sources that were read have no report of attacks"
	case AttackNoReport:
		return "The sources were read and have none. That does not say that nobody uses the flaw"
	}
	return "Nothing was read about it, or what was read is too old"
}

// AttackSentence says what is known in one or two sentences.
func AttackSentence(r *model.AttackRecord) string {
	switch r.Answer {
	case AttackUsed:
		return usedSentence(r)
	case AttackCodePublic:
		return "Exploit code is public. " + noReport(r)
	case AttackNoReport:
		text := noReport(r)
		if a := r.Assessment; a != nil {
			return text + " CISA saw none when it looked on " + DayInWords(a.On) + "."
		}
		return text + " Nobody has assessed it."
	}
	switch r.Missing {
	case model.AttackOldData:
		return "Not known. The lists about attacks were read too long ago to say anything today."
	case model.AttackOneList:
		return "Not known. CISA's list of attacked flaws does not have it, and no other list was read."
	case model.AttackNotNamed:
		return "Not known. Nothing in the content names this flaw, so no list was asked for it."
	case model.AttackUnread:
		return "Not known. A line of a list about attacks could not be read, and it can be about this flaw."
	case model.AttackTooNew:
		return "Not known. The flaw became public on " + DayInWords(r.Published) + ", after the lists about attacks were read."
	}
	return "Not known. The content has no lists about attacks."
}

func usedSentence(r *model.AttackRecord) string {
	text := "Used in attacks."
	seen := slices.IndexFunc(r.Statements, func(s model.AttackStatement) bool { return s.Hand == model.HandFirst && s.Published != "" })
	switch {
	case r.ObservedSince != "":
		text = "Used in attacks since " + monthInWords(r.ObservedSince) + "."
	case seen >= 0:
		text = "Used in attacks. " + r.Statements[seen].Publisher + " saw it and reported it on " + DayInWords(r.Statements[seen].Published) + "."
		if r.ListedSince != "" {
			text += " On the CISA list since " + DayInWords(r.ListedSince) + "."
		}
	case r.ListedSince != "":
		text = "Used in attacks. On the CISA list since " + DayInWords(r.ListedSince) + "."
	default:
		for _, s := range r.Statements {
			if s.Report != "" {
				text = fmt.Sprintf("Used in attacks, says report %s of %s, as of %s.", s.Report, s.Publisher, DayInWords(s.AsOf))
				break
			}
		}
	}
	switch r.Ransomware {
	case model.RansomwareKnown:
		text += " Ransomware is known to use it."
	case model.RansomwareNotKnown:
		text += " CISA knows of no use for ransomware."
	}
	if r.TracesFirst {
		text += " CISA asks to save the evidence before the update."
	}
	return text
}

// noReport counts the lists that would have named an attack.
func noReport(r *model.AttackRecord) string {
	n, first, last := 0, "", ""
	for _, s := range r.Read {
		switch s.Feed {
		case model.FeedKEV, model.FeedSSVC, model.FeedTTI:
			if s.Old {
				continue
			}
			if n++; first == "" || s.ReadOn < first {
				first = s.ReadOn
			}
			last = max(last, s.ReadOn)
		}
	}
	text := "No report of attacks was found in " + Plural(n, "source", "sources") + ", last read on " + DayInWords(last)
	if first != last { // the one that was read last says nothing for the others
		text = "No report of attacks was found in " + Plural(n, "source", "sources") + ", read between " + DayInWords(first) + " and " + DayInWords(last)
	}
	return text + "."
}

// AttackerNeeds reads from a CVSS vector what an attacker has to have before the
// attack, "" when the vector does not say it.
func AttackerNeeds(vector string) string {
	has := func(part string) bool { return strings.Contains("/"+vector+"/", "/"+part+"/") }
	person := ""
	if has("UI:R") || has("UI:A") || has("UI:P") {
		person = " A person has to take part."
	}
	switch {
	case has("AV:P"):
		return "An attacker needs the machine in the hands." + person
	case has("AV:L") && (has("PR:L") || has("PR:H")):
		return "An attacker needs an account on the machine first." + person
	case has("AV:L"):
		return "An attacker needs to get something onto the machine first." + person
	case has("AV:A") && has("PR:N"):
		return "An attacker needs to be in the same network. No account is needed." + person
	case has("AV:A"):
		return "An attacker needs to be in the same network and an account." + person
	case has("AV:N") && has("PR:N"):
		return "It works over the network, and no account is needed." + person
	case has("AV:N"):
		return "It works over the network, and an account is needed." + person
	}
	return ""
}

// DayInWords writes 2023-11-03 as "3 November 2023" and 2023-11 as "November
// 2023". Anything else stays as it is.
func DayInWords(s string) string {
	if d, err := time.Parse(time.DateOnly, s); err == nil {
		return d.Format("2 January 2006")
	}
	if d, err := time.Parse("2006-01", s); err == nil {
		return d.Format("January 2006")
	}
	return s
}

func monthInWords(s string) string { return DayInWords(s[:min(len(s), 7)]) }

// AttackDayWords is a point of the time line in a few words, with a detail.
func AttackDayWords(d model.AttackDay) (title, detail string) {
	by := Visible(d.Publisher, 100)
	switch d.Kind {
	case model.DayPublished:
		return "Made public", "The day of the CVE record"
	case model.DayObserved:
		return "First attacks seen", "By " + by
	case model.DayReported:
		return "Report of attacks", strings.TrimSpace("By " + by + " " + Visible(d.Of, 64))
	case model.DayListed:
		return "On the list of " + by, "The day on the list, and not that of the first attack"
	case model.DayCode:
		if d.Of == model.CodeConcept {
			return "Proof of concept public", "Assessed by " + by
		}
		return "Exploit code public", "On " + Visible(d.Of, 253)
	case model.DayAssessed:
		return "Assessed, nothing seen", "By " + by
	case model.DayLooked:
		return "Looked, saw nothing", "By " + by
	case model.DayLastReport:
		return "Latest activity in the report", strings.TrimSpace(by + " " + Visible(d.Of, 64))
	}
	return Visible(d.Kind, 40), ""
}

// AttackHandWords says how a publisher knows what it states.
func AttackHandWords(h model.Hand) string {
	switch h {
	case model.HandFirst:
		return "Saw it first hand"
	case model.HandReport:
		return "Report that names its proof"
	case model.HandAuthority:
		return "Public list, shows no evidence"
	case model.HandRepeated:
		return "Repeats what another one says"
	}
	return "Not said how it knows"
}

// AttackReviewWords says who has read the source of an entry.
func AttackReviewWords(r model.AttackReview) string {
	switch {
	case r.ReviewedBy != "":
		return "Read by " + Visible(r.ReviewedBy, 100) + " on " + DayInWords(r.ReviewedOn)
	case r.By == model.MadeByFeed:
		return "Taken from the list on " + DayInWords(r.ReadOn)
	case r.By == model.MadeByPerson:
		return "Written by a person"
	case r.By == model.MadeByRule:
		return "Found by a rule. No person has read it yet"
	}
	return "Proposed by a program. No person has read it yet"
}

// AttackRoleWords is what a technique does in the attack.
func AttackRoleWords(role string) string {
	switch role {
	case model.RoleWayIn:
		return "How attackers get in"
	case model.RoleFirstEffect:
		return "What they reach first"
	case model.RoleLaterEffect:
		return "What can follow"
	}
	return "Goes with the attack"
}

// AttackChangeWords says a change in one sentence. where is "CVE-2023-4911 in
// glibc", or the CVE alone.
func AttackChangeWords(c AttackChange, where string) (title, detail string) {
	have := Plural(c.Machines, "machine has it", "machines have it")
	switch {
	case c.Kind == AttackRansomware && c.After.Ransomware:
		title = "Ransomware uses " + where + " now. " + have
	case c.Kind == AttackRansomware:
		title = "Ransomware use of " + where + " is no longer stated"
	case c.Kind == AttackListed && c.After.Listed:
		title = "CISA lists " + where + " now, which was known to be used"
	case c.Kind == AttackListed:
		title = "CISA no longer lists " + where + ". Another source still says that attackers use it"
	case c.After.Used():
		title = "Attackers use " + where + ". " + have
	case c.Before.Used():
		title = "No source says any more that attackers use " + where
	case c.After.Answer == AttackCodePublic:
		title = "Exploit code for " + where + " is public. " + have
	case c.After.Answer == AttackNoReport:
		title = "The sources name no exploit code for " + where + " any more"
	default:
		title = "Whether attackers use " + where + " is not known any more"
	}
	if c.ContentVersion > 0 {
		detail = fmt.Sprintf("Content %d", c.ContentVersion)
	}
	if c.After.Used() && c.After.Since != "" && c.Kind == AttackAnswerChanged {
		detail = strings.TrimPrefix(detail+", stated since "+DayInWords(c.After.Since), ", ")
	}
	return title, detail
}

// AttackSummary are the numbers behind the sentence for somebody who reads
// nothing else.
type AttackSummary struct {
	// Flaws are used by attackers and open on Machines, unless a setting keeps them
	// off. Exposed of them are exposed, by version included, on ExposedMachines.
	Flaws, Machines, Exposed, ExposedMachines, Ransomware int
	All, NotChecked                                       int
	// Missing and ReadOn say how good the lists are.
	Missing, ReadOn string
}

// Text is the sentence (docs/research/intel.md 6.1). The first rule that holds
// speaks, and how many machines were not checked is always said.
func (s AttackSummary) Text(now time.Time) string {
	text := ""
	switch {
	case s.Exposed > 0:
		text = Plural(s.Exposed, "flaw", "flaws") + " on " + Plural(s.ExposedMachines, "machine is", "machines are") + " used in real attacks elsewhere"
		if s.Exposed > 1 {
			text = strings.Replace(text, " machine is ", " machine are ", 1)
		} else {
			text = strings.Replace(text, " machines are ", " machines is ", 1)
		}
		if s.Ransomware > 0 {
			text += fmt.Sprintf(", %d of them by ransomware", s.Ransomware)
			if s.Exposed == 1 {
				text = strings.Replace(text, fmt.Sprintf(", %d of them by ransomware", s.Ransomware), ", also by ransomware", 1)
			}
		}
		text += "."
	case s.Flaws > 0:
		text = Plural(s.Flaws, "flaw", "flaws") + " used in attacks may affect " + Plural(s.Machines, "machine", "machines") + ". Their settings could not be read."
	case s.Missing != "":
		text = "We cannot say which flaws are used in attacks: " + s.lists(now) + "."
	default:
		text = "None of the flaws found is on a list of flaws that attackers use, as of " + DayInWords(s.ReadOn) + "."
	}
	if s.Missing != "" && s.Exposed+s.Flaws > 0 {
		text += " There can be more: " + s.lists(now) + "."
	}
	if s.NotChecked > 0 {
		text += " " + SomeMachines(s.NotChecked, s.All) + " not checked."
	}
	return text
}

// lists says what is wrong with the lists about attacks.
func (s AttackSummary) lists(now time.Time) string {
	switch s.Missing {
	case model.AttackOldData:
		if d, err := time.Parse(time.DateOnly, s.ReadOn); err == nil {
			return "the lists are " + Plural(int(now.Sub(d).Hours()/24), "day", "days") + " old"
		}
		return "the lists are too old"
	case model.AttackUnread:
		return "a line of a list could not be read"
	case model.AttackOneList:
		return "only CISA's list was read"
	}
	return "the content has no lists about it"
}
