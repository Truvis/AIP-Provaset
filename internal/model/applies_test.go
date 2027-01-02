package model

import "testing"

// The history has a line for what somebody has changed, and not for what moves by itself.
func TestChangedFrom(t *testing.T) {
	read := func(shape string, state ConditionState, text string) ConditionRead {
		return ConditionRead{ID: "x", Shape: shape, State: state, Read: text}
	}
	for _, c := range []struct {
		what     string
		old, now ConditionRead
		want     bool
	}{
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
