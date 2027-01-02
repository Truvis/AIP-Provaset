package model

import (
	"strings"
	"testing"
)

// The scan says why a question is open, and the report, the API and every page have this
// sentence. A setting that is not in its file is no file that could not be opened: whoever gives
// the scanner more rights for it has worked for nothing.
func TestWhyAQuestionIsOpen(t *testing.T) {
	const file = "/etc/ssh/ssh_config"
	det := &Detection{Summary: "Only with VerifyHostKeyDNS.", Exposure: &Condition{Description: "True when VerifyHostKeyDNS is on."}}
	for _, c := range []struct {
		name    string
		missing []string
		read    []FactValue
		want    string
	}{
		{"read, and not in it", []string{"kv." + file}, []FactValue{{Path: "kv." + file + ".verifyhostkeydns", Value: false}}, "VerifyHostKeyDNS is not set in " + file + ". What counts then is not known"},
		{"read, and a person can overrule it", []string{"kv." + file}, []FactValue{{Path: "kv." + file + ".verifyhostkeydns", Value: "ask"}}, file + " was read, and it does not settle this"},
		{"not read", []string{"kv." + file}, nil, file + " could not be opened"},
		{"nothing is open", nil, nil, ""},
	} {
		f := &Finding{Verdict: VerdictAffectedExposureUnknown, Basis: BasisExposureUnknown, MissingFacts: c.missing, Evidence: c.read}
		if f.Reason = ReasonOf(f, det); f.Reason.Unread != c.want {
			t.Errorf("%s: %q, want %q", c.name, f.Reason.Unread, c.want)
		}
		if c.want != "" && f.NotReadWords() != c.want {
			t.Errorf("%s: a report says %q, want %q", c.name, f.NotReadWords(), c.want)
		}
	}
}

// Every file that a detection of the part that may only add can ask for keeps its whole name, with
// and without a setting behind it.
func TestFileBehindAFact(t *testing.T) {
	for _, file := range addedFiles {
		file = strings.ReplaceAll(file, "*.conf", "demo.conf")
		for _, name := range []string{"ssh.service", "cups.socket", "fstrim.timer"} {
			file := strings.ReplaceAll(file, "*", name)
			for _, more := range []string{"", ".mode"} {
				if got := FactFilePath("kv." + file + more); got != file {
					t.Errorf("kv.%s%s: %q", file, more, got)
				}
			}
		}
	}
	if got := FactFilePath("kv./etc/nsswitch.conf.service"); got != "/etc/nsswitch.conf" {
		t.Errorf("%q", got)
	}
}
