package model

import (
	"fmt"
	"strings"
	"time"
)

// This file has the answers to "why does this machine not have CVE X?"
// (docs/research/audiences.md section 3.6). There are ten, and one of them is
// always given. Three say that a machine does not have a flaw, and five say that
// nobody knows. The two never look alike.

// WhyAnswer is one of the ten answers.
type WhyAnswer string

const (
	// AnswerNotInstalled: the package that the CVE is about is not there.
	AnswerNotInstalled WhyAnswer = "not_installed"
	// AnswerRepaired: the installed version has the fix.
	AnswerRepaired WhyAnswer = "repaired"
	// AnswerNotAffected: the vendor says so, or the version is older than the flaw.
	AnswerNotAffected WhyAnswer = "not_affected"
	// AnswerNoStatement: the feed says nothing about the CVE for this release.
	AnswerNoStatement WhyAnswer = "no_statement"
	// AnswerNoData: nothing in the content names the CVE.
	AnswerNoData WhyAnswer = "no_data"
	// AnswerNotCompared: the installed build cannot be held against the data.
	AnswerNotCompared WhyAnswer = "not_compared"
	// AnswerNotRun: the detection failed, was skipped, or cannot check a machine
	// of this kind.
	AnswerNotRun WhyAnswer = "not_run"
	// AnswerNotRead: the machine, or the part of it that decides, was not read.
	AnswerNotRead WhyAnswer = "not_read"
	// AnswerHasIt: it is there. A list may not show it.
	AnswerHasIt WhyAnswer = "has_it"
	// AnswerOtherEntry: a detection for another CVE answers for this one too.
	AnswerOtherEntry WhyAnswer = "other_entry"
)

// WhyAnswers returns the ten in the order of the page.
func WhyAnswers() []WhyAnswer {
	return []WhyAnswer{AnswerNotInstalled, AnswerRepaired, AnswerNotAffected, AnswerNoStatement, AnswerNoData, AnswerNotCompared, AnswerNotRun, AnswerNotRead, AnswerHasIt, AnswerOtherEntry}
}

// WhyMark is what an answer means. Each has a form and a word of its own.
type WhyMark string

const (
	MarkHasNot  WhyMark = "has_not"   // does not have it
	MarkUnknown WhyMark = "not_known" // never counts as good
	MarkHas     WhyMark = "has"
	MarkSee     WhyMark = "see_there"
)

// WhyMarks returns the four, the one that matters most first.
func WhyMarks() []WhyMark { return []WhyMark{MarkHas, MarkUnknown, MarkSee, MarkHasNot} }

// Mark is what the answer means. An answer that this program does not know is
// "not known" and never a good one.
func (a WhyAnswer) Mark() WhyMark {
	switch a {
	case AnswerNotInstalled, AnswerRepaired, AnswerNotAffected:
		return MarkHasNot
	case AnswerHasIt:
		return MarkHas
	case AnswerOtherEntry:
		return MarkSee
	}
	return MarkUnknown
}

// Title is the answer in a few words.
func (a WhyAnswer) Title() string {
	switch a {
	case AnswerNotInstalled:
		return "Not installed"
	case AnswerRepaired:
		return "Repaired"
	case AnswerNotAffected:
		return "Not affected"
	case AnswerNoStatement:
		return "No statement for this release"
	case AnswerNoData:
		return "Provaset has no data about it"
	case AnswerNotCompared:
		return "Could not be compared"
	case AnswerNotRun:
		return "The detection did not run here"
	case AnswerNotRead:
		return "This machine was not read"
	case AnswerHasIt:
		return "It has it"
	case AnswerOtherEntry:
		return "Another entry answers for it"
	}
	return "Not known"
}

// Label is the mark in words.
func (m WhyMark) Label() string {
	switch m {
	case MarkHasNot:
		return "Does not have it"
	case MarkHas:
		return "Has it"
	case MarkSee:
		return "See there"
	}
	return "Not known"
}

// Explanation is the answer about one CVE on one machine with everything that it
// rests on. The same code makes it that decides in a scan.
type Explanation struct {
	ID     string    `json:"id"`
	Answer WhyAnswer `json:"answer"`
	Mark   WhyMark   `json:"mark"`
	// Title and Sentence are the answer for people. Both are plain text with names
	// from the machine in them.
	Title    string `json:"title"`
	Sentence string `json:"sentence"`
	// System is the release of the machine: "debian 12".
	System string `json:"system,omitempty"`
	// Packages are what the CVE is about, as the data for this system names them.
	Packages []string `json:"packages,omitempty"`
	// Package is the installed one that decided, with its version, the sign and the
	// version that it was compared with. From is the first version with the flaw.
	Package   string `json:"package,omitempty"`
	Installed string `json:"installed,omitempty"`
	Op        string `json:"op,omitempty"`
	Fixed     string `json:"fixed,omitempty"`
	From      string `json:"from,omitempty"`
	// Subscription is the paid service whose subscribers alone get Fixed, "" when
	// everybody does. The installed version can be higher and not have the fix.
	Subscription string `json:"subscription,omitempty"`
	// Verdict is that of a finding, for an answer that has one.
	Verdict Verdict `json:"verdict,omitempty"`
	Basis   Basis   `json:"basis,omitempty"`
	// Detection is the one that decided, "" when the version data did. Through is
	// the CVE whose entry stands for this one.
	Detection string `json:"detection,omitempty"`
	Through   string `json:"through,omitempty"`
	// Unread is true when no person has read Detection.
	Unread bool `json:"unread,omitempty"`
	// Source is where the statement comes from, FeedTime how old it is.
	Source   RowSource `json:"source,omitzero"`
	FeedTime time.Time `json:"feed_time,omitzero"`
	// Others are releases that have a statement when this one has none.
	Others []string `json:"others,omitempty"`
	// Reason says why there is no answer, Missing which facts it would need.
	Reason  string   `json:"reason,omitempty"`
	Missing []string `json:"missing,omitempty"`
	// Steps are the rows and conditions that were looked at, as in a log.
	Steps []TraceEvent `json:"steps,omitempty"`
	// Finding is what the computation says, for a caller that compares it with what
	// is stored.
	Finding *Finding `json:"-"`
}

// Finish sets the mark, the title and the sentence from the other fields.
func (x *Explanation) Finish() {
	x.Mark, x.Title, x.Sentence = x.Answer.Mark(), x.Answer.Title(), x.sentence()
}

func (x *Explanation) sentence() string {
	about := "This CVE is about " + packagesInWords(x.Packages) + "."
	system := x.System
	if system == "" {
		system = "this system"
	}
	because := func(text string) string {
		if x.Reason == "" {
			return text
		}
		return text + " " + capital(strings.TrimSuffix(x.Reason, ".")) + "."
	}
	switch x.Answer {
	case AnswerNotInstalled:
		if len(x.Packages) == 1 {
			return about + " That package is not on this machine."
		}
		return about + " None of them is on this machine."
	case AnswerRepaired:
		return fmt.Sprintf("Installed is %s %s, and the flaw is fixed since %s.", x.Package, x.Installed, x.Fixed)
	case AnswerNotAffected:
		if x.From != "" && x.Op == "<" {
			return fmt.Sprintf("Installed is %s %s, which is older than the flaw. It came with %s.", x.Package, x.Installed, x.From)
		}
		if x.Reason != "" && x.Package != "" {
			return because(fmt.Sprintf("Installed is %s %s.", x.Package, x.Installed))
		}
		return fmt.Sprintf("Installed is %s %s, and the vendor says that %s is not affected.", x.Package, x.Installed, system)
	case AnswerNoStatement:
		text := "Nothing in the content says whether this CVE is in the packages of " + system + "."
		if len(x.Others) > 0 {
			text += " There are statements for " + someInWords(x.Others, 4) + "."
		}
		return because(text)
	case AnswerNoData:
		return because("No detection and no version data name this CVE. That says nothing about this machine.")
	case AnswerNotCompared:
		return because("The installed version cannot be held against the data.")
	case AnswerNotRun:
		return because("The detection has no answer about this machine.")
	case AnswerNotRead:
		if len(x.Missing) > 0 {
			return because("A part of this machine that decides was not read.")
		}
		return because("Nobody can say it about this machine now.")
	case AnswerHasIt:
		text := "This machine has it"
		if x.Package != "" {
			text += ": " + strings.TrimSpace(x.Package+" "+x.Installed)
			switch {
			case x.Fixed != "" && x.Subscription != "":
				text += ". The fix is only in " + x.Subscription + ", as version " + x.Fixed
			case x.Fixed != "":
				text += ", fixed in " + x.Fixed
			}
		}
		text += "."
		switch x.Verdict {
		case VerdictAffectedNotExposed:
			text += " A setting or a condition keeps the flaw from being used here."
		case VerdictAffectedExposureUnknown:
			text += " Whether a setting prevents it is not known."
		case VerdictPotential:
			text = "The version that this machine shows has it. Nobody has looked at the package itself."
		}
		return because(text)
	case AnswerOtherEntry:
		return "The entry " + x.Through + " stands for it here. They are one flaw under several numbers."
	}
	return because("Nobody knows.")
}

func packagesInWords(names []string) string {
	switch len(names) {
	case 0:
		return "software that is not installed here"
	case 1:
		return "the package " + names[0]
	}
	return "the packages " + someInWords(names, 5)
}

func someInWords(names []string, most int) string {
	if n := len(names); n > most {
		return strings.Join(names[:most], ", ") + fmt.Sprintf(" and %d more", n-most)
	}
	if n := len(names); n > 1 {
		return strings.Join(names[:n-1], ", ") + " and " + names[n-1]
	}
	return strings.Join(names, "")
}

func capital(s string) string {
	if s == "" || s[0] < 'a' || s[0] > 'z' {
		return s
	}
	// A name of a package at the beginning stays as it is.
	if word, _, _ := strings.Cut(s, " "); strings.ContainsAny(word, "0123456789-_./:") {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}
