package ask

import (
	"net"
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
