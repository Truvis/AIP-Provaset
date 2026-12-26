package scan

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strings"
	"testing"

	"provaset/internal/content"
	"provaset/internal/model"
	"provaset/internal/safetest"
	"provaset/schema"
)

// sshOffer plays the first two messages of an SSH server.
func sshOffer(kex string) func(net.Conn) {
	payload := append([]byte{20}, make([]byte, 16)...)
	for _, list := range []string{kex, "ssh-ed25519", "chacha20-poly1305@openssh.com", "chacha20-poly1305@openssh.com", "", "", "none", "none", "", ""} {
		payload = append(binary.BigEndian.AppendUint32(payload, uint32(len(list))), list...)
	}
	payload = append(payload, 0, 0, 0, 0, 0)
	first := append(append(binary.BigEndian.AppendUint32(nil, uint32(1+len(payload)+8)), 8), payload...)
	return func(c net.Conn) {
		defer c.Close()
		_, _ = io.WriteString(c, "SSH-2.0-x\r\n")
		_, _ = c.Write(append(first, make([]byte, 8)...))
		_, _ = io.Copy(io.Discard, c)
	}
}

func safeTestDetection(id, service string) *model.Detection {
	d := &model.Detection{ID: id, Title: "An offer", Validation: model.Validation{Tier: model.TierT3}, Severity: model.Severity{Label: model.LevelMedium}, SafeTest: &model.SafeTest{
		Service: service, Questions: []model.SafeQuestion{{ID: "offer", Kind: safetest.KindSSH}},
		Flawed: model.SafeCondition{Evidence: []model.Quote{{Quote: "without it a server is vulnerable", URL: "https://project.example/"}},
			Any: []model.SafeAlternative{{Decides: "vendor", All: []model.SafeClause{{Question: "offer", Field: "kex", Op: safetest.OpHasNot, Values: []string{"kex-strict-s-v00@openssh.com"}}}}}},
		CannotTell: []string{"what the client does"},
	}}
	if service != "ssh" {
		d.SafeTest.Questions[0] = model.SafeQuestion{ID: "offer", Kind: safetest.KindGreeting, Name: service}
		d.SafeTest.Flawed.Any[0].All[0] = model.SafeClause{Question: "offer", Field: "version", Op: safetest.OpInRange, Ranges: []model.SafeRange{{Fixed: "4.92"}}}
	}
	return d
}

func TestOutsideTargets(t *testing.T) {
	rules, err := safetest.ParseRules([]byte(`
format: provaset-control/1
networks: [{name: lab, ranges: [192.0.2.0/24]}]
policies: [{name: Lab, applies_to: [{network: lab}], settings: {care.level: normal, ask.safe_tests: on}}]
`))
	if err != nil {
		t.Fatal(err)
	}
	set := &content.Set{Detections: []*model.Detection{
		{ID: "CVE-2099-0001"}, safeTestDetection("CVE-2099-0002", "ssh"), safeTestDetection("CVE-2099-0003", "smtp"),
	}}
	for name, c := range map[string]struct {
		target string
		play   func(net.Conn)
		rules  *safetest.Rules
		want   func(*testing.T, model.TargetReport, map[string]Result)
	}{
		"seen": {"outside:192.0.2.1:22/ssh", sshOffer("curve25519-sha256"), rules, func(t *testing.T, tr model.TargetReport, r map[string]Result) {
			if tr.Error != "" || len(tr.Findings) != 1 || tr.Findings[0].Verdict != model.VerdictExposed || tr.Findings[0].Basis != model.BasisHarmlessTest {
				t.Fatalf("%+v", tr)
			}
			if got := tr.Findings[0].Basis.SeenBy(); got != "seen by a harmless test" {
				t.Errorf("words: %q", got)
			}
			if tr.DetectionsEvaluated != 1 || tr.DetectionsWithoutProbe != 2 || r["CVE-2099-0002"].Finding == nil {
				t.Errorf("%+v, %+v", tr, r)
			}
		}},
		"repaired says nothing about the machine": {"outside:192.0.2.2:22/ssh", sshOffer("curve25519-sha256,kex-strict-s-v00@openssh.com"), rules, func(t *testing.T, tr model.TargetReport, r map[string]Result) {
			if tr.Error != "" || len(tr.Findings) != 0 || len(tr.SafeTests) != 1 || tr.SafeTests[0].Outcome != model.SafeNotSeen {
				t.Fatalf("%+v", tr)
			}
			// Nobody who follows findings may take this for the end of one.
			if got := r["CVE-2099-0002"]; got.Finding != nil || !strings.Contains(got.Reason, "proves nothing") {
				t.Errorf("%+v", got)
			}
			if tr.Counts.NotAffected != 0 || tr.Counts.AffectedNotExposed != 0 {
				t.Errorf("counted as clean: %+v", tr.Counts)
			}
		}},
		"no answer": {"outside:192.0.2.3:22/ssh", func(c net.Conn) { c.Close() }, rules, func(t *testing.T, tr model.TargetReport, r map[string]Result) {
			if !strings.Contains(tr.Error, "nothing was learned") {
				t.Errorf("%+v", tr)
			}
		}},
		"switched off": {"outside:192.0.2.4:22/ssh", nil, nil, func(t *testing.T, tr model.TargetReport, r map[string]Result) {
			if !strings.Contains(tr.Error, "ask.safe_tests") {
				t.Errorf("%+v", tr)
			}
		}},
		"no test for it": {"outside:192.0.2.5:27017/mongodb", nil, rules, func(t *testing.T, tr model.TargetReport, r map[string]Result) {
			if !strings.Contains(tr.Error, "nothing was checked") {
				t.Errorf("%+v", tr)
			}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			results := map[string]Result{}
			rep, err := Run(t.Context(), set, []string{c.target}, Options{
				Rules: c.rules, OnResult: func(_ string, r Result) { results[r.DetectionID] = r },
				DialOutside: func(context.Context, string, string) (net.Conn, error) {
					if c.play == nil {
						t.Error("a connection was opened")
						return nil, errors.New("no")
					}
					l, err := net.Listen("tcp", "127.0.0.1:0")
					if err != nil {
						return nil, err
					}
					defer l.Close()
					go func() {
						if theirs, err := l.Accept(); err == nil {
							c.play(theirs)
						}
					}()
					return net.Dial("tcp", l.Addr().String())
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			raw, err := json.Marshal(rep)
			if err != nil {
				t.Fatal(err)
			}
			if err := schema.Validate(schema.ReportID, raw); err != nil {
				t.Errorf("the report breaks its schema: %v", err)
			}
			c.want(t, rep.Targets[0], results)
		})
	}
}
