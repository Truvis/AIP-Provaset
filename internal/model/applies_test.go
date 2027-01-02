package model

import "testing"

// The history has a line for what somebody has changed, and not for what moves by itself.
func TestChangedFrom(t *testing.T) {
	read := func(shape string, state ConditionState, text string) ConditionRead {
		return ConditionRead{ID: "x", Shape: shape, State: state, Read: text}
	}
	tried := func(c ConditionRead, value string) ConditionRead {
		c.Tried, c.Value = TriedAutomatic, value
		return c
	}
	for _, c := range []struct {
		what     string
		old, now ConditionRead
		want     bool
	}{
		// A door was opened, a flaw went from Protected to Yes, and the history said nothing.
		{"opened, and a test got in since", read("kernel-setting", ConditionNotThere, "io_uring_disabled 2"), tried(read("kernel-setting", ConditionThere, "io_uring_disabled 0"), "io_uring_disabled 0"), true},
		{"shut, and the test did not get in any more", tried(read("kernel-setting", ConditionThere, "io_uring_disabled 0"), "io_uring_disabled 0"), read("kernel-setting", ConditionNotThere, "io_uring_disabled 2"), true},
		{"a test got in against the same setting", read("kernel-setting", ConditionNotThere, "io_uring_disabled 2"), tried(read("kernel-setting", ConditionThere, "io_uring_disabled 2 was read, and a test got in"), "io_uring_disabled 2"), false},
		{"both times with a test, and nobody knows which wins", tried(read("kernel-setting", ConditionNotRead, "two words"), "x 2"), tried(read("kernel-setting", ConditionThere, "x 0"), "x 0"), true},
		{"the test says it alone", read("kernel-setting", ConditionNotThere, "x 2"), tried(read("kernel-setting", ConditionThere, "the door was open"), ""), false},
		{"a part that a test has loaded", read("kernel-module", ConditionThere, "every account can have sctp loaded"), tried(read("kernel-module", ConditionThere, "sctp is loaded"), "sctp is loaded"), false},
		{"another value that lets it in", read("kernel-setting", ConditionThere, "perf 2"), read("kernel-setting", ConditionThere, "perf 1"), true},
		{"the same value", read("kernel-setting", ConditionThere, "perf 2"), read("kernel-setting", ConditionThere, "perf 2"), false},
		{"an account has had it loaded", read("kernel-module", ConditionThere, "every account can have sctp loaded"), read("kernel-module", ConditionThere, "sctp is loaded"), false},
		{"a card was put in", read("device", ConditionNotThere, "none"), read("device", ConditionThere, "1"), true},
		{"one account more", read("accounts", ConditionThere, "2 accounts"), read("accounts", ConditionThere, "3 accounts"), false},
		{"nobody could read it", read("server-setting", ConditionNotRead, ""), read("server-setting", ConditionThere, "yes"), false},
		{"a program that runs now", read(ShapeInUse, ConditionNotThere, "a"), read(ShapeInUse, ConditionThere, "b"), false},
	} {
		if got := c.now.ChangedFrom(c.old); got != c.want {
			t.Errorf("%s: %v", c.what, got)
		}
	}
}

// Every combination of up to three conditions, against the rule in other words. A wrong
// "Protected" or "Not in use" is the worst error, so they need a condition that is not there,
// is proven, and has one of these two words.
func TestDecide(t *testing.T) {
	var kinds []Taken
	for _, s := range append(ConditionStates(), "", "something new") {
		for _, proven := range []bool{true, false} {
			for _, word := range []Answer{AnswerProtected, AnswerNotInUse, AnswerOnlyIf, AnswerYes, ""} {
				kinds = append(kinds, Taken{State: s, Proven: proven, Word: word})
			}
		}
	}
	for _, trial := range []Trial{TrialUnread, TrialRead} { // a door that was open is there
		kinds = append(kinds, Taken{State: ConditionThere, Answered: trial})
	}
	check := func(list ...Taken) {
		shut, away, unread, person, trial := Answer(""), false, len(list) == 0, false, TrialNone
		for _, x := range list {
			trial = max(trial, x.Answered)
			switch x.State {
			case ConditionThere:
			case ConditionPerson:
				person = true
			case ConditionNotThere:
				if away = true; x.Proven && shut == "" && (x.Word == AnswerProtected || x.Word == AnswerNotInUse) {
					shut = x.Word
				}
			default:
				unread = true
			}
		}
		want := AnswerYes
		switch {
		case trial == TrialRead:
		case trial == TrialUnread && !away:
		case trial == TrialUnread: // two statements stand against each other
			want = AnswerNotChecked
		case shut != "":
			want = shut
		case away:
			want = AnswerOnlyIf
		case unread:
			want = AnswerNotChecked
		case person:
			want = AnswerOnlyIf
		}
		got, by := Decide(list)
		if got != want {
			t.Fatalf("%+v: %s, want %s", list, got, want)
		}
		if trial != TrialNone && !got.Counts() {
			t.Fatalf("%+v: the flaw has answered, and the answer is %s", list, got)
		}
		if trial != TrialNone {
			if by < 0 || list[by].Answered != trial {
				t.Fatalf("%+v: the test did not decide, but %d", list, by)
			}
			return
		}
		if (by >= 0) != (got != AnswerYes && len(list) > 0) || by >= 0 && list[by].State == ConditionThere {
			t.Fatalf("%+v: %s because of %d", list, got, by)
		}
	}
	check()
	for _, a := range kinds {
		check(a)
		for _, b := range kinds {
			check(a, b)
			for _, c := range kinds {
				check(a, b, c)
			}
		}
	}
}

// Of several conditions one is enough, so the most urgent one counts, and all of them have to
// be shut and proven before the flaw is.
func TestStateOf(t *testing.T) {
	read := func(s ConditionState, proven bool) ConditionRead { return ConditionRead{State: s, Proven: proven} }
	for _, c := range []struct {
		what   string
		in     []ConditionRead
		state  ConditionState
		proven bool
		by     int
	}{
		{"nothing", nil, ConditionNotRead, false, -1},
		{"one is there", []ConditionRead{read(ConditionNotThere, true), read(ConditionThere, true)}, ConditionThere, true, 1},
		{"one was not read", []ConditionRead{read(ConditionNotThere, true), read(ConditionNotRead, true)}, ConditionNotRead, true, 1},
		{"all are shut", []ConditionRead{read(ConditionNotThere, true), read(ConditionNotThere, true)}, ConditionNotThere, true, 0},
		{"one has no proof", []ConditionRead{read(ConditionNotThere, true), read(ConditionNotThere, false)}, ConditionNotThere, false, 0},
	} {
		if state, proven, by := StateOf(c.in); state != c.state || proven != c.proven || by != c.by {
			t.Errorf("%s: %s %v %d", c.what, state, proven, by)
		}
	}
}

func TestPlaceOfAnAnswer(t *testing.T) {
	for i, a := range Answers() {
		if a.Place() != i+1 || AnswerAt(i+1) != a || a.Word() == "" || a.Counts() != (i < 3) || a.Rank() != len(Answers())-i {
			t.Errorf("%s: %d %s %v", a, a.Place(), a.Word(), a.Counts())
		}
	}
	if AnswerAt(0) != AnswerNotChecked || AnswerAt(6) != AnswerNotChecked || Answer("no").Place() != 2 || (*Applies)(nil).AnswerOf() != AnswerNotChecked {
		t.Error("what nobody knows is not called \"Not checked\"")
	}
}
