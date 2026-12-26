package vercmp

import "testing"

func TestPlain(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
		ok   bool
	}{
		{"8.5.5", "8.5.12", -1, true}, {"9.0.0-P41", "9.0.0-P7", 1, true}, {"9.0.0", "9.0.0-P1", -1, true}, {"10.0.0", "9.0.0-P41", 1, true}, {"2024.03", "2024.3", 0, true},
		// The forms of devices, as their rows write them.
		{"13.1-49.13", "13.1-64.39", -1, true}, {"10.2.10-h9", "10.2.10-h10", -1, true}, {"10.2.10-h14", "10.2.12-h2", -1, true}, {"10.2.13", "10.2.12-h2", 1, true}, {"10.2.12", "10.2.12-h2", -1, true},
		{"21.2R3-S6", "21.2R3-S7", -1, true}, {"21.2R3", "21.2R3-S1", -1, true}, {"22.3R2-S2", "22.3R3", -1, true}, {"8.0.3-24322831", "8.0.3-24262322", 1, true}, {"10.2.1.9-57sv", "10.2.1.13-72sv", -1, true},
		{"7.2.2-72806", "7.2.2-72806-1", -1, true}, {"15.2(7)E3", "15.2(7)E4", -1, true}, {"9.12(4)7", "9.12(4)52", -1, true}, {"12.5.0.1", "12.5.0.0", 1, true}, {"9.1", "9.1.0", 0, true},
		{"17.9.4a", "17.9.5", 0, false}, {"17.9.4a", "17.9.4", 0, false}, {"15.2(7)E3", "15.2(7)M3", 0, false}, {"1.0-rc1", "1.0", 0, false}, {"15.1X49-D110", "15.1R7", 0, false}, {"13.1-37.38 FIPS", "13.1-49.13", 0, false},
		{"R81.20 Take 99", "81", 0, false}, {"", "1", 0, false}, {"1-", "1", 0, false},
	} {
		if got, ok := Plain(c.a, c.b); got != c.want || ok != c.ok {
			t.Errorf("%s and %s: %d %v", c.a, c.b, got, ok)
		}
		if got, ok := Plain(c.b, c.a); got != -c.want || ok != c.ok {
			t.Errorf("%s and %s: %d %v", c.b, c.a, got, ok)
		}
	}
}
