package web

import (
	"testing"
	"time"

	"provaset/internal/model"
)

// A door that was open in an earlier scan has the time of that scan, and the reason why nobody
// could ask again. Nobody may read it as news of the last scan.
func TestWhenATestWasAsked(t *testing.T) {
	now := time.Date(2027, 1, 2, 9, 0, 0, 0, time.UTC)
	open := model.Tried{Result: model.TryOpen, At: now.Add(-2 * time.Hour)}
	kept := open
	kept.Kept = "port 6379 was asked 5 times without a login in the last ten minutes"
	read := open
	read.Reviewed = true
	for _, c := range []struct {
		t    model.Tried
		want string
	}{
		{open, "Today, 07:00 UTC. Made automatically, not reviewed."},
		{read, "Today, 07:00 UTC. A person has read this test."},
		{kept, "Today, 07:00 UTC. It could not be asked again: port 6379 was asked 5 times without a login in the last ten minutes. Made automatically, not reviewed."},
		{model.Tried{Result: model.TryNotChecked, At: now}, "Made automatically, not reviewed."},
	} {
		if got := triedAbout(now, c.t); got != c.want {
			t.Errorf("%q, want %q", got, c.want)
		}
	}
}
