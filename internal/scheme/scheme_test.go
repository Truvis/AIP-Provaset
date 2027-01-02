package scheme

import (
	"slices"
	"testing"
)

// The traps of the table in docs/PLATFORMS.md section 2.4. That every version of every
// real file is read and ordered as in the reference is tried by internal/makers.
func TestTraps(t *testing.T) {
	const below, equal, above, apart = -1, 0, 1, 9
	for _, c := range []struct {
		scheme, a, b string
		want         int
	}{
		{"winbuild", "10.0.26100.32995", "10.0.26100.34029", below},
		{"winbuild", "10.0.26200.1", "10.0.26100.34029", apart},
		{"fortios", "7.4.9", "7.4.10", below},
		{"fortios", "7.4.9", "7.6.0", apart},
		{"panos", "10.2.4-h16", "10.2.5", below}, // and 10.2.5 lacks that repair: the ranges say so
		{"panos", "11.1.10", "11.1.10-h1", below},
		{"netscaler", "13.1-37.293 FIPS", "13.1-59.19", apart},
		{"vsphere", "8.0.2-22380479", "8.0.3-24022510", below},
		{"vsphere", "8.0.3-24674464", "8.0.2-24674465", above}, // the update counts before the build
		{"junos", "23.4R2-S8.13", "23.4R3", below},
		{"junos", "15.1X49-D100", "15.1R7", apart},
		{"junos-evo", "23.4R2-S8-EVO", "23.4R2-S8", equal},
		{"bigip", "17.5.1", "17.5.1.0", equal},
		{"eos", "4.32.2F", "4.31.9M", above},
		{"eos", "4.32.2F", "4.32.2M", equal},
		{"gaia", "R81.20", "R81.20 Take 99", below},
		{"gaia", "R81.20 Take 99", "R82 Take 1", apart},
		{"sonicos", "6.5.4.4-44v-21-1452", "6.5.4.14-109n", apart},
		{"sma100", "10.2.1.13-72sv", "10.2.1.14-75sv", below},
		{"ivanti", "22.7R2.4", "22.7R2.5", below},
		{"ivanti", "9.1R17", "9.1R18", below},
		{"ios", "15.2(7)E3", "15.2(7)E4", apart},
		{"ios", "15.2(7)E3", "15.2(7)E3", equal},
		{"iosxe", "17.9.4", "17.9.4a", below},
		{"iosxe", "17.9.4a", "17.9.5", below},
		{"iosxe", "16.12.1z1", "16.12.2", apart},
		{"asa", "9.16(4)104", "9.16.4.104", equal},
		{"asa", "9.20.4.235", "9.20.4.54", apart}, // a hot fix of an older build
		{"ise", "3.3 Patch 6", "3.3.0 p6", equal},
		{"cisco", "14SU1", "14SU2", apart},
		{"dotted", "15", "15.0", equal},
		{"dotted", "9.10", "9.9", above},
		{"early2", "9.0.0.M26", "9.0.0", below},
		{"early2", "9.0.0-RC1", "9.0.0.M26", above},
		{"early2", "9.0.0-RC1", "8.5.100", above},
		{"zimbra", "9.0.0-P41", "9.0.0", above},
		{"zimbra", "9.0.0-P41", "10.0.0", below},
		{"sfos", "18.5.3-408", "18.5.10", below},
		{"sfos", "19.0.0", "18.5.10", above},
		{"dsm", "7.2.1-69057", "7.2.1-69057-6", below},
		{"dsm", "7.2-64570-4", "7.2.1-69057", below},
		{"qts", "5.1.2.2533", "5.1.10.2533", below},
		{"routeros", "7.25beta3", "7.25", below},
		{"routeros", "7.24rc2", "7.24beta10", above},
		{"routeros", "6.49", "6.49.21", below},
		{"numbers", "15.02.1748.053", "15.2.1748.53", equal},
	} {
		s, ok := Get(c.scheme)
		if !ok {
			t.Fatalf("%s is not known", c.scheme)
		}
		a, readA := s.Parse(c.a)
		b, readB := s.Parse(c.b)
		if !readA || !readB {
			t.Errorf("%s: %q read %v, %q read %v", c.scheme, c.a, readA, c.b, readB)
			continue
		}
		got, ok := Compare(a, b)
		if !ok {
			got = apart
		}
		if got != c.want {
			t.Errorf("%s: %s and %s: %d, want %d", c.scheme, c.a, c.b, got, c.want)
		}
		if back, ok := Compare(b, a); ok && back != -got {
			t.Errorf("%s: %s and %s are not turned round: %d", c.scheme, c.b, c.a, back)
		}
	}
}

func TestTextsThatAreNoVersion(t *testing.T) {
	for scheme, texts := range map[string][]string{
		"vsphere": {"6.7.3-17700523", "8.0 U3b", "8.0.3"},
		"fortios": {"7.4", "7.4.x", "v7.4.1", "7.4.1.2"},
		"bigip":   {"17.5.1.11.0.177.12-EHF"},
		"ftd":     {"7.4.12-HZ-3"},
		"ios":     {"15.2(7E3"},
		"zimbra":  {"9.0.0_P41"},
		"panos":   {"publication", "10.2.x"},
	} {
		s, _ := Get(scheme)
		for _, text := range texts {
			if _, ok := s.Parse(text); ok {
				t.Errorf("%s reads %q", scheme, text)
			}
		}
	}
	for _, name := range Names() {
		s, _ := Get(name)
		for _, text := range []string{"", " ", "x", "7.4.1\u200b", " 7.4.1", "7.4.1 ", "7.4.1\n", "7.4.1\x00", "9999999999999999999999999999999999999999999999999999999999999999999"} {
			if _, ok := s.Parse(text); ok {
				t.Errorf("%s reads %q", name, text)
			}
		}
	}
	if _, ok := Get("guess"); ok || slices.Contains(Names(), "") {
		t.Error("a scheme that nobody wrote is known")
	}
}

func TestBranches(t *testing.T) {
	for _, c := range []struct {
		scheme, older, newer string
	}{
		{"eos", "4.31.9M", "4.32.0F"}, {"junos", "15.1R7", "15.1X49-D100"}, {"junos", "15.1X53-D10", "16.1R1"},
		{"sonicos", "6.5.4.14-109n", "7.0.1-5035"}, {"early2", "8.9.99", "9.0.0.M1"}, {"dotted1", "128.9.0", "129"}, {"netscaler", "13.1-59.19", "14.1-8.50"},
	} {
		s, _ := Get(c.scheme)
		a, _ := s.Parse(c.older)
		b, _ := s.Parse(c.newer)
		if CompareBranches(s.Branch(a), s.Branch(b)) >= 0 || CompareBranches(s.Branch(b), s.Branch(a)) <= 0 {
			t.Errorf("%s: the branch of %s is not older than that of %s", c.scheme, c.older, c.newer)
		}
	}
	s, _ := Get("dotted")
	a, _ := s.Parse("1.0")
	b, _ := s.Parse("99.1")
	if CompareBranches(s.Branch(a), s.Branch(b)) != 0 {
		t.Error("a program with one line of versions has two branches")
	}
}
