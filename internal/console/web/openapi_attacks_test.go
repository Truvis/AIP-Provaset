package web

import (
	"provaset/internal/console/core"
	"provaset/internal/model"
)

// The fixed lists of values that only the routes about attacks and one flaw use.
func init() {
	enum(model.Attacks())
	enum(append(model.PackedAttackFeeds(), model.FeedNotes, model.FeedTTI))
	enum([]model.Hand{model.HandFirst, model.HandReport, model.HandAuthority, model.HandRepeated})
	enum(model.WhyMarks())
	enum(model.WhyAnswers())
	enum(core.CVEStates())
	enum([]core.AttackChangeKind{core.AttackAnswerChanged, core.AttackRansomware, core.AttackListed})
	enum([]model.RowStatus{model.StatusFixed, model.StatusUnfixed, model.StatusNotAffected})
}
