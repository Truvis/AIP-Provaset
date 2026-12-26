package vercmp

import "testing"

func TestPlain(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
		ok   bool
	}{
		{"8.5.5", "8.5.12", -1, true}, {"9.0.0-P41", "9.0.0-P7", 1, true}, {"9.0.0", "9.0.0-P1", -1, true}, {"10.0.0", "9.0.0-P41", 1, true}, {"2024.03", "2024.3", 0, true},
		{"17.9.4a", "17.9.5", 0, false}, {"15.2(7)E3", "15.2(7)E4", 0, false}, {"1.0-rc1", "1.0", 0, false}, {"", "1", 0, false},
	} {
		if got, ok := Plain(c.a, c.b); got != c.want || ok != c.ok {
			t.Errorf("%s and %s: %d %v", c.a, c.b, got, ok)
		}
		if got, ok := Plain(c.b, c.a); got != -c.want || ok != c.ok {
			t.Errorf("%s and %s: %d %v", c.b, c.a, got, ok)
		}
	}
}
