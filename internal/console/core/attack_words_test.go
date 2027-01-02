package core

import (
	"strings"
	"testing"
	"time"

	"provaset/internal/model"
)

// notAllowed are words that no list of attacked flaws can support.
var notAllowed = []string{"not exploited", "not used in attacks", "safe", "no threat", "no attacks", "harmless", "secure"}

func honest(t *testing.T, texts ...string) {
	t.Helper()
	for _, s := range texts {
		for _, w := range notAllowed {
			if strings.Contains(strings.ToLower(s), w) {
				t.Errorf("%q says more than a source can: %q", s, w)
			}
		}
		if strings.Contains(s, "%!") || strings.Contains(s, "  ") || strings.Contains(s, "\u2014") {
			t.Errorf("a hole or a dash in %q", s)
		}
	}
}

func TestAttackWordsAreHonest(t *testing.T) {
	read := []model.AttackSource{{Feed: model.FeedKEV, ReadOn: "2026-12-25"}, {Feed: model.FeedSSVC, ReadOn: "2026-12-24"}, {Feed: model.FeedTTI, ReadOn: "2026-12-01", Old: true}, {Feed: model.FeedATTACK, ReadOn: "2026-12-25"}}
	records := map[string]*model.AttackRecord{
		"Used in attacks since October 2023. Ransomware is known to use it. CISA asks to save the evidence before the update.":                         {Answer: AttackUsed, ObservedSince: "2023-10-10", ListedSince: "2023-11-02", Ransomware: model.RansomwareKnown, TracesFirst: true},
		"Used in attacks. On the CISA list since 6 April 2022. CISA knows of no use for ransomware.":                                                   {Answer: AttackUsed, ListedSince: "2022-04-06", Ransomware: model.RansomwareNotKnown},
		"Used in attacks. Aqua Security saw it and reported it on 3 November 2023. On the CISA list since 21 November 2023.":                           {Answer: AttackUsed, ListedSince: "2023-11-21", Statements: []model.AttackStatement{{Publisher: "Aqua Security", Hand: model.HandFirst, Published: "2023-11-03"}}},
		"Used in attacks, says report TT-1 of TRUV.IS, as of 24 December 2026.":                                                                        {Answer: AttackUsed, Statements: []model.AttackStatement{{Publisher: "TRUV.IS", Report: "TT-1", AsOf: "2026-12-24"}}},
		"Exploit code is public. No report of attacks was found in 2 sources, read between 24 December 2026 and 25 December 2026.":                     {Answer: AttackCodePublic, Read: read},
		"No report of attacks was found in 2 sources, read between 24 December 2026 and 25 December 2026. CISA saw none when it looked on 2 May 2024.": {Answer: AttackNoReport, Read: read, Assessment: &model.AttackAssessment{Exploitation: model.SSVCNone, On: "2024-05-02"}},
		"No report of attacks was found in 2 sources, read between 24 December 2026 and 25 December 2026. Nobody has assessed it.":                     {Answer: AttackNoReport, Read: read},
		"Not known. The lists about attacks were read too long ago to say anything today.":                                                             {Answer: AttackNotKnown, Missing: model.AttackOldData},
		"Not known. Nothing in the content names this flaw, so no list was asked for it.":                                                              {Answer: AttackNotKnown, Missing: model.AttackNotNamed},
		"No report of attacks was found in 1 source, last read on 25 December 2026. Nobody has assessed it.":                                           {Answer: AttackNoReport, Read: read[:1]},
		"Not known. A line of a list about attacks could not be read, and it can be about this flaw.":                                                  {Answer: AttackNotKnown, Missing: model.AttackUnread},
		"Not known. The flaw became public on 24 December 2026, after the lists about attacks were read.":                                              {Answer: AttackNotKnown, Missing: model.AttackTooNew, Published: "2026-12-24"},
		"Not known. CISA's list of attacked flaws does not have it, and no other list was read.":                                                       {Answer: AttackNotKnown, Missing: model.AttackOneList},
		"Not known. The content has no lists about attacks.":                                                                                           {Answer: AttackNotKnown, Missing: model.AttackNoData},
	}
	for want, r := range records {
		if got := AttackSentence(r); got != want {
			t.Errorf("got  %s\nwant %s", got, want)
		}
		honest(t, AttackSentence(r))
	}
	for _, a := range append(model.Attacks(), "something else") {
		honest(t, AttackLabel(a), AttackMeaning(a))
		if a == "something else" && AttackLabel(a) != "Not known" {
			t.Errorf("a word that nobody knows is %q", AttackLabel(a))
		}
	}
	states := []AttackState{{Answer: AttackNotKnown}, {Answer: AttackNoReport}, {Answer: AttackCodePublic}, {Answer: AttackUsed, Since: "2026-12-01"}, {Answer: AttackUsed, Listed: true, Ransomware: true}}
	for _, before := range states {
		for _, after := range states {
			for _, kind := range AttackChanges(before, after) {
				c := AttackChange{Kind: kind, Before: before, After: after, Machines: 3, ContentVersion: 42}
				title, detail := AttackChangeWords(c, "CVE-2023-4911 in glibc")
				if honest(t, title, detail); title == "" || !strings.Contains(title, "CVE-2023-4911 in glibc") || !strings.HasPrefix(detail, "Content 42") {
					t.Errorf("%q %q", title, detail)
				}
			}
		}
	}
	for _, kind := range []string{model.DayPublished, model.DayObserved, model.DayReported, model.DayListed, model.DayCode, model.DayAssessed, model.DayLooked, model.DayLastReport} {
		title, detail := AttackDayWords(model.AttackDay{Kind: kind, Publisher: "CISA", Of: "x"})
		if honest(t, title, detail); title == "" || title == kind {
			t.Errorf("%s has no words", kind)
		}
	}
}

// What counts as news: a step up always, a first look never, and data that got
// too old only for a flaw that was used.
func TestWhatIsNews(t *testing.T) {
	unknown, none, code, used := AttackState{Answer: AttackNotKnown}, AttackState{Answer: AttackNoReport}, AttackState{Answer: AttackCodePublic}, AttackState{Answer: AttackUsed}
	listed, ransom := AttackState{Answer: AttackUsed, Listed: true}, AttackState{Answer: AttackUsed, Listed: true, Ransomware: true}
	for _, c := range []struct {
		before, after AttackState
		want          string
	}{
		{none, code, "answer"}, {code, none, "answer"}, {unknown, used, "answer"}, {used, unknown, "answer"}, {unknown, none, ""}, {none, unknown, ""}, {code, unknown, ""}, {unknown, code, ""},
		{used, listed, "cisa"}, {listed, used, "cisa"}, {listed, ransom, "ransomware"}, {ransom, listed, "ransomware"}, {none, ransom, "answer ransomware"}, {ransom, none, "answer"}, {none, none, ""},
	} {
		var got []string
		for _, k := range AttackChanges(c.before, c.after) {
			got = append(got, string(k))
		}
		if strings.Join(got, " ") != c.want {
			t.Errorf("%+v to %+v: %v, want %q", c.before, c.after, got, c.want)
		}
	}
	if w := WorstAttack([]AttackState{code, listed, none}); !w.Used() || !w.Listed {
		t.Errorf("%+v", w)
	}
	if w := WorstAttack(nil); w.Answer != AttackNotKnown {
		t.Errorf("%+v", w)
	}
	if w := WorstAttack([]AttackState{none, unknown}); w.Answer != AttackNotKnown { // nobody has looked at one of the two
		t.Errorf("%+v", w)
	}
}

func TestAttackSummary(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	for want, s := range map[string]AttackSummary{
		"3 flaws on 12 machines are used in real attacks elsewhere, 1 of them by ransomware. 6 of 41 machines were not checked.": {Flaws: 4, Machines: 14, Exposed: 3, ExposedMachines: 12, Ransomware: 1, All: 41, NotChecked: 6},
		"1 flaw on 12 machines is used in real attacks elsewhere, also by ransomware.":                                           {Flaws: 1, Machines: 12, Exposed: 1, ExposedMachines: 12, Ransomware: 1, All: 41},
		"2 flaws on 1 machine are used in real attacks elsewhere.":                                                               {Flaws: 2, Machines: 1, Exposed: 2, ExposedMachines: 1, All: 41},
		"2 flaws used in attacks may affect 4 machines. Their settings could not be read.":                                       {Flaws: 2, Machines: 4, All: 41},
		"We cannot say which flaws are used in attacks: the lists are 19 days old. 1 of 1 machine was not checked.":              {Missing: model.AttackOldData, ReadOn: "2026-12-06", All: 1, NotChecked: 1},
		"We cannot say which flaws are used in attacks: the content has no lists about it.":                                      {Missing: model.AttackNoData, All: 41},
		"2 flaws on 1 machine are used in real attacks elsewhere. There can be more: the lists are 19 days old.":                 {Flaws: 2, Machines: 1, Exposed: 2, ExposedMachines: 1, All: 41, Missing: model.AttackOldData, ReadOn: "2026-12-06"},
		"We cannot say which flaws are used in attacks: a line of a list could not be read.":                                     {Missing: model.AttackUnread, All: 41, ReadOn: "2026-12-24"},
		"None of the flaws found is on a list of flaws that attackers use, as of 23 December 2026.":                              {ReadOn: "2026-12-23", All: 41},
	} {
		if got := s.Text(now); got != want {
			t.Errorf("got  %s\nwant %s", got, want)
		}
		honest(t, s.Text(now))
	}
}

func TestAttackerNeeds(t *testing.T) {
	for vector, want := range map[string]string{
		"CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H": "An attacker needs an account on the machine first.",
		"CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H": "It works over the network, and no account is needed.",
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H": "It works over the network, and no account is needed. A person has to take part.",
		"": "", "nonsense": "",
	} {
		if got := AttackerNeeds(vector); got != want {
			t.Errorf("%s: %q, want %q", vector, got, want)
		}
	}
}

// Only content without lists is said to have none. A flaw that the content does not name, or that
// is newer than the lists, has a reason of its own.
func TestWhyNobodyKnowsOfAttacks(t *testing.T) {
	const none = "the content has no lists about attacks"
	seen := map[string]string{}
	for _, missing := range []string{model.AttackNoData, model.AttackOneList, model.AttackOldData, model.AttackNotNamed, model.AttackUnread, model.AttackTooNew, model.AttackNoContent} {
		text := AttacksMissingText(missing)
		if other, twice := seen[text]; text == "" || twice || (text == none) != (missing == model.AttackNoData) {
			t.Errorf("%s is %q, as %s is", missing, text, other)
		}
		seen[text] = missing
	}
}
