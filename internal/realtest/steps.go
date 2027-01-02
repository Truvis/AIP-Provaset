package realtest

import (
	"maps"
	"slices"

	"provaset/internal/model"
)

// The closed list of steps (docs/REAL_TESTS.md section 3). What a step sends is a constant
// in package ask. A file chooses among the words here, and the path of a web request is the
// one value that is free, in the form of checkPath.
const (
	StepSSHHello  = "ssh-hello"
	StepTLSHello  = "tls-hello"
	StepHTTP      = "http"
	StepTCPAsk    = "tcp-ask"
	StepUDPAsk    = "udp-ask"
	StepKernelAsk = "kernel-ask"
)

// Phrases of tcp-ask.
const (
	PhraseRedisPing   = "redis-ping"
	PhraseMongoHello  = "mongodb-hello"
	PhraseMongoHelloZ = "mongodb-hello-zlib"
	PhraseSMTPEhlo    = "smtp-ehlo"
)

// Questions of udp-ask and kernel-ask.
const (
	QuestionDNS     = "dns-recursion"
	QuestionUserNS  = "user-namespace"
	QuestionUserNet = "user-network"
	QuestionBPF     = "bpf-program"
	QuestionPerf    = "perf-own-process"
	QuestionPerfK   = "perf-with-kernel"
	QuestionIOUring = "io-uring"
	QuestionSocket  = "socket"
)

// Words of answers.
const (
	AnswerTaken   = "taken"   // the kernel did what was asked
	AnswerRefused = "refused" // it said no
	wordNone      = "none"    // the server says nothing about it, or offers none
)

// kind is what the engine knows about one step with its values.
type kind struct {
	place []string
	// speaks are the programs that understand the question. Nil means every one that the
	// place allows.
	speaks []string
	class  model.TestClass
	// fields of the answer, each with its words, nil where any word can stand.
	fields map[string][]string
}

var (
	network = []string{PlaceService, PlaceWeb}
	mongo   = map[string][]string{"compressors": {wordNone, "snappy", "zlib", "zstd"}, "wire_version": nil}
)

// kindOf returns what the engine knows about a step, false for one that is not on the list.
func kindOf(s Step) (kind, bool) {
	switch s.Step {
	case StepSSHHello:
		return kind{place: []string{PlaceService}, speaks: []string{"sshd"}, class: model.ClassAsks,
			fields: map[string][]string{"software": nil, "kex": nil, "host_keys": nil, "ciphers": nil, "macs": nil, "compression": nil}}, true
	case StepTLSHello:
		return kind{place: []string{PlaceWeb}, class: model.ClassAsks,
			fields: map[string][]string{"version": {"1.0", "1.1", "1.2", "1.3"}, "cipher": nil, "alpn": {"h2", "http/1.1", wordNone},
				"alert": {wordNone, "protocol-version", "no-application-protocol", "handshake-failure", "other"}}}, true
	case StepHTTP:
		k := kind{place: []string{PlaceWeb}, class: model.ClassAsks, fields: map[string][]string{"status": nil, "allow": nil, "allow_first": nil, "dav": nil, "auth": nil, "type": nil}}
		switch s.Method {
		case "GET", "HEAD", "OPTIONS":
		case "TRACE", "PROPFIND":
			k.class = model.ClassTouches
		default:
			return kind{}, false
		}
		return k, true
	case StepTCPAsk:
		k := kind{place: []string{PlaceService}, class: model.ClassAsks}
		switch s.Phrase {
		case PhraseRedisPing:
			k.speaks, k.fields = []string{"redis-server", "valkey-server"}, map[string][]string{"reply": {"pong", "login-needed", "protected-mode"}}
		case PhraseMongoHello:
			k.speaks, k.fields = []string{"mongod"}, mongo
		case PhraseMongoHelloZ:
			k.speaks, k.class, k.fields = []string{"mongod"}, model.ClassTouches, maps.Clone(mongo)
			k.fields["packed"] = []string{"zlib", wordNone}
		case PhraseSMTPEhlo:
			k.speaks, k.fields = []string{"exim4", "exim", "master"}, map[string][]string{"extensions": nil, "auth": nil}
		default:
			return kind{}, false
		}
		return k, true
	case StepUDPAsk:
		if s.Question != QuestionDNS {
			return kind{}, false
		}
		return kind{place: []string{PlaceService}, speaks: []string{"named", "unbound"}, class: model.ClassAsks,
			fields: map[string][]string{"recursion": {"yes", "no"}, "code": {"noerror", "formerr", "servfail", "nxdomain", "notimp", "refused", "other"}}}, true
	case StepKernelAsk:
		switch s.Question {
		case QuestionUserNS, QuestionUserNet, QuestionBPF, QuestionPerf, QuestionPerfK, QuestionIOUring:
		case QuestionSocket:
			if !slices.Contains(Families, s.Family) {
				return kind{}, false
			}
		default:
			return kind{}, false
		}
		return kind{place: []string{PlaceMachine}, class: model.ClassAsks, fields: map[string][]string{"answer": {AnswerTaken, AnswerRefused}, "errno": nil}}, true
	}
	return kind{}, false
}

// Families are the kinds of sockets that kernel-ask can ask for.
var Families = []string{"sctp", "tipc", "alg", "mptcp"}

// ports are the usual ones of each program. A test can name no other, so a file can lead
// the scanner to no port that the engine does not connect with this program.
var ports = map[string][]int{
	"sshd": {22}, "redis-server": {6379}, "valkey-server": {6379}, "mongod": {27017, 27018, 27019},
	"nginx": webPorts, "httpd": webPorts, "apache2": webPorts, "haproxy": webPorts, "caddy": webPorts, "java": {8080, 8443, 8081, 8180, 80, 443},
	"named": {53}, "unbound": {53}, "exim4": {25, 587}, "exim": {25, 587}, "master": {25, 587},
}

var webPorts = []int{80, 443, 8080, 8443, 8000, 8888}

// single are the programs that speak one language on every port that they have.
var single = []string{"sshd", "redis-server", "valkey-server", "mongod", "named", "unbound", "exim4", "exim"}

// OneLanguage reports whether a program speaks one language only, whatever port it has.
func OneLanguage(program string) bool { return slices.Contains(single, program) }

// MayAsk reports whether a port that no test names can be asked when the machine says that the
// program listens there.
func MayAsk(program string, port int) bool {
	return OneLanguage(program) || slices.Contains(ports[program], port)
}

// accounts are the names under which the packages of a program run it. A program that is not
// here runs as root at first, like the one that passes a port on to a container.
var accounts = map[string][]string{
	"redis-server": {"redis"}, "valkey-server": {"valkey", "redis"}, "mongod": {"mongodb", "mongod"},
	"java": {"tomcat", "tomcat7", "tomcat8", "tomcat9", "tomcat10", "tomcat11"},
}

// RunsAs reports whether an account is one that only runs one of these programs.
func RunsAs(programs []string, account string) bool {
	return account != "" && slices.ContainsFunc(programs, func(p string) bool { return slices.Contains(accounts[p], account) })
}

// ClassOf computes the class of a test from its steps. A step that is not on the list
// counts as touching, which is the class that nobody gets without asking.
func ClassOf(steps []Step) model.TestClass {
	for _, s := range steps {
		if k, ok := kindOf(s); !ok || k.class != model.ClassAsks {
			return model.ClassTouches
		}
	}
	return model.ClassAsks
}

// FieldsOf returns the names of the fields that the answer of a step can have.
func FieldsOf(s Step) []string {
	k, _ := kindOf(s)
	return slices.Sorted(maps.Keys(k.fields))
}
