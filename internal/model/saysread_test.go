package model

import "testing"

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
