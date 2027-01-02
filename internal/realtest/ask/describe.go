package ask

import (
	"net"
	"slices"
	"strconv"
	"strings"

	"provaset/internal/realtest"
)

// describe says what a step sends, for the report.
func describe(s realtest.Step, spot Spot) string {
	switch s.Step {
	case realtest.StepSSHHello:
		return "nothing: the list of methods is from the login of the scan"
	case realtest.StepTLSHello:
		out := "a TLS hello"
		if len(s.Versions) > 0 {
			out += " with the versions " + strings.Join(s.Versions, ", ")
		}
		if len(s.ALPN) > 0 {
			out += " that offers " + strings.Join(s.ALPN, ", ")
		}
		return out
	case realtest.StepHTTP:
		out := s.Method + " " + s.Path + " HTTP/1.1"
		if s.Method == "PROPFIND" {
			out += " with Depth: 0"
		}
		return out + ", without a body"
	case realtest.StepTCPAsk:
		switch s.Phrase {
		case realtest.PhraseRedisPing:
			return "PING"
		case realtest.PhraseMongoHello:
			return "the first message of a driver (isMaster), which offers snappy, zstd and zlib"
		case realtest.PhraseMongoHelloZ:
			return "the first message of a driver (isMaster), packed with zlib, with its true length"
		case realtest.PhraseSMTPEhlo:
			return "EHLO provaset.invalid, QUIT"
		}
	case realtest.StepUDPAsk:
		return "a question for the zone 127.in-addr.arpa, without the wish that the server asks others"
	case realtest.StepKernelAsk:
		switch s.Question {
		case realtest.QuestionUserNS:
			return "unshare(CLONE_NEWUSER)"
		case realtest.QuestionUserNet:
			return "unshare(CLONE_NEWUSER|CLONE_NEWNET)"
		case realtest.QuestionBPF:
			return "bpf(BPF_PROG_LOAD), a socket filter that returns 0"
		case realtest.QuestionPerf:
			return "perf_event_open, a clock of the own process, switched off"
		case realtest.QuestionPerfK:
			return "perf_event_open, a clock of the own process with its time in the kernel, switched off"
		case realtest.QuestionIOUring:
			return "io_uring_setup with one place"
		case realtest.QuestionSocket:
			return "socket() of the family " + s.Family
		}
	}
	return s.Step
}

// Asked is the question of a test in the words of the engine, for a test that no person has read.
func Asked(steps []realtest.Step) string {
	if len(steps) == 0 {
		return ""
	}
	switch s := steps[0]; s.Step {
	case realtest.StepSSHHello:
		return "What does the SSH server offer?"
	case realtest.StepTLSHello:
		return "What does the web server offer before the page?"
	case realtest.StepHTTP:
		return "What does the web server say to " + s.Method + " " + s.Path + "?"
	case realtest.StepTCPAsk:
		switch s.Phrase {
		case realtest.PhraseRedisPing:
			return "What does Redis say to PING without a login?"
		case realtest.PhraseMongoHello, realtest.PhraseMongoHelloZ:
			return "What does MongoDB offer before a login?"
		case realtest.PhraseSMTPEhlo:
			return "What does the mail server offer?"
		}
	case realtest.StepUDPAsk:
		return "What does the name server say about names of others?"
	case realtest.StepKernelAsk:
		switch s.Question {
		case realtest.QuestionUserNS:
			return "What does the kernel say when this account wants users of its own?"
		case realtest.QuestionUserNet:
			return "What does the kernel say when this account wants a network of its own?"
		case realtest.QuestionBPF:
			return "What does the kernel say when this account loads a BPF program?"
		case realtest.QuestionPerf, realtest.QuestionPerfK:
			return "What does the kernel say when this account measures a program?"
		case realtest.QuestionIOUring:
			return "What does the kernel say when this account wants an io_uring?"
		case realtest.QuestionSocket:
			return "What does the kernel say when this account wants a socket of the family " + s.Family + "?"
		}
	}
	return "What does the machine say to " + steps[0].Step + "?"
}

// maxShutWords is how many words of one answer ShutWords names.
const maxShutWords = 4

// ShutWords says what a door that was shut for the scanner answered, in the words of the engine. It
// is for a test that no person has read: what its own sentence says about the flaw would stand
// beside a finding, and could be wrong.
func ShutWords(t *realtest.Test, answers map[string]realtest.Answer) string {
	var said []string
	for _, field := range t.ShutWhen.Fields() {
		step, name, _ := strings.Cut(field, ".")
		words := answers[step].Fields[name]
		if len(words) == 0 {
			continue
		}
		shown := slices.Clone(words[:min(len(words), maxShutWords)])
		for i := range shown {
			shown[i] = clip(shown[i], 24)
		}
		text := strings.ReplaceAll(name, "_", " ") + " " + strings.Join(shown, ", ")
		if more := len(words) - len(shown); more > 0 {
			text += " and " + strconv.Itoa(more) + " more"
		}
		said = append(said, text)
	}
	const rest = ". It can be another one for others, and it closes nothing."
	return "The answer was: " + clip(strings.Join(said, "; "), 200-len(rest)-len("The answer was: ")) + rest
}

func clip(s string, most int) string {
	if len(s) <= most {
		return s
	}
	return strings.ToValidUTF8(s[:most-3], "") + "..."
}

// Repeat is a line that a person can type to see the same answer, "" when there is none.
func Repeat(s realtest.Step, spot Spot, target string) string {
	host, port, _ := net.SplitHostPort(spot.Address)
	switch s.Step {
	case realtest.StepSSHHello:
		if target == "" {
			return ""
		}
		return "ssh -vv -o BatchMode=yes " + target + " exit 2>&1 | grep -A 11 'peer server KEXINIT'"
	case realtest.StepTLSHello:
		if len(s.ALPN) > 0 {
			return "openssl s_client -connect " + spot.Address + " -alpn " + strings.Join(s.ALPN, ",") + " < /dev/null 2>&1 | grep -E 'ALPN|Protocol'"
		}
		return "openssl s_client -connect " + spot.Address + " < /dev/null 2>&1 | grep -E 'Protocol|Cipher'"
	case realtest.StepHTTP:
		scheme := "http://"
		if spot.TLS {
			scheme = "https://"
		}
		more := ""
		if s.Method == "PROPFIND" {
			more = " -H 'Depth: 0'"
		}
		if s.Path == "*" {
			return "curl -sk -o /dev/null -D - -X OPTIONS --request-target '*' " + scheme + spot.Address + "/"
		}
		if s.Method == "HEAD" {
			return "curl -skI " + scheme + spot.Address + s.Path
		}
		return "curl -sk -o /dev/null -D - -X " + s.Method + more + " " + scheme + spot.Address + s.Path
	case realtest.StepTCPAsk:
		switch s.Phrase {
		case realtest.PhraseRedisPing:
			return "redis-cli -h " + host + " -p " + port + " PING"
		case realtest.PhraseMongoHello, realtest.PhraseMongoHelloZ:
			return "mongosh 'mongodb://" + spot.Address + "/?compressors=zlib' --eval 'db.hello().compression'"
		case realtest.PhraseSMTPEhlo:
			return "openssl s_client -starttls smtp -connect " + spot.Address + " -name provaset.invalid < /dev/null"
		}
	case realtest.StepUDPAsk:
		return "dig @" + host + " -p " + port + " 127.in-addr.arpa. SOA +norecurse | grep flags"
	case realtest.StepKernelAsk:
		switch s.Question {
		case realtest.QuestionUserNS:
			return "unshare -U -r true && echo taken"
		case realtest.QuestionUserNet:
			return "unshare -U -r -n true && echo taken"
		case realtest.QuestionSocket:
			return "perl -e '" + perlAsk + "' " + s.Family
		}
		return "perl -e '" + perlAsk + "' " + s.Question
	}
	return ""
}
