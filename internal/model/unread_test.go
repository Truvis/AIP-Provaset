package model

import (
	"strings"
	"testing"
)

// A title stays one that the schema takes, and nobody gets the words before it twice.
func TestTitleUnread(t *testing.T) {
	for in, want := range map[string]string{"A flaw": "Not reviewed: A flaw", "Not reviewed: A flaw": "Not reviewed: A flaw", strings.Repeat("ä", 200): "Not reviewed: " + strings.Repeat("ä", 183) + "..."} {
		if got := TitleUnread(in); got != want || len([]rune(got)) > maxTitle {
			t.Errorf("%q", got)
		}
	}
}
