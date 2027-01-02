package ask

import (
	"strings"
	"testing"

	"provaset/internal/realtest"
)

// What a shut door answered stands there in the words of the engine, short, and with what the
// rule of the test looked at.
func TestShutWords(t *testing.T) {
	leaf := func(field string) realtest.Rule { return realtest.Rule{Field: field, Has: []string{"x"}} }
	test := &realtest.Test{Says: realtest.Says{Shut: "An attacker cannot get in here."}, ShutWhen: realtest.Rule{All: []realtest.Rule{leaf("hello.compression"), leaf("hello.compression"), leaf("hello.kex")}}}
	long := []string{strings.Repeat("a", 60), "b", "c", "d", "e", "f"}
	got := ShutWords(test, map[string]realtest.Answer{"hello": {Outcome: realtest.Answered, Fields: map[string][]string{"compression": {"none", "zlib@openssh.com"}, "kex": long, "macs": {"m"}}}})
	if want := "The answer was: compression none, zlib@openssh.com; kex aaaaaaaaaaaaaaaaaaaaa..., b, c, d and 2 more. It can be another one for others, and it closes nothing."; got != want {
		t.Errorf("%q", got)
	}
	for i := range long {
		long[i] = strings.Repeat("é", 100)
	}
	if got := ShutWords(test, map[string]realtest.Answer{"hello": {Fields: map[string][]string{"compression": long, "kex": long}}}); len(got) > 200 {
		t.Errorf("%d: %q", len(got), got)
	}
}

// Every question that the engine knows has words of its own.
func TestAsked(t *testing.T) {
	steps := []realtest.Step{{Step: realtest.StepSSHHello}, {Step: realtest.StepTLSHello}, {Step: realtest.StepHTTP, Method: "OPTIONS", Path: "/"}, {Step: realtest.StepUDPAsk, Question: realtest.QuestionDNS}}
	for _, p := range []string{realtest.PhraseRedisPing, realtest.PhraseMongoHello, realtest.PhraseMongoHelloZ, realtest.PhraseSMTPEhlo} {
		steps = append(steps, realtest.Step{Step: realtest.StepTCPAsk, Phrase: p})
	}
	for _, q := range []string{realtest.QuestionUserNS, realtest.QuestionUserNet, realtest.QuestionBPF, realtest.QuestionPerf, realtest.QuestionPerfK, realtest.QuestionIOUring, realtest.QuestionSocket} {
		steps = append(steps, realtest.Step{Step: realtest.StepKernelAsk, Question: q, Family: "sctp"})
	}
	for _, s := range steps {
		if got := Asked([]realtest.Step{s}); !strings.HasSuffix(got, "?") || strings.HasPrefix(got, "What does the machine say") {
			t.Errorf("%+v: %q", s, got)
		}
	}
}
