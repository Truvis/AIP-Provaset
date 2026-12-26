package safetest

import (
	"slices"
	"time"
)

// Limits of one test and of one connection.
const (
	MaxQuestions = 3
	MaxClauses   = 6
	MaxAny       = 6
	MaxRanges    = 12
	// MaxSent is more than any question here needs. A page through TLS is the
	// longest with some 700 bytes, most others need less than 200.
	MaxSent = 1536
	// MaxRead is where reading ends, whatever the service still has to say.
	MaxRead = 64 << 10
	// Patience is the time for one connection from the first packet to the last.
	Patience = 10 * time.Second
	// Listening is the time in which a service that speaks first has to do so. One
	// that waits for its client holds a place for us as long as we stay. The lab
	// showed it with Artemis, which writes an error when nobody speaks for ten seconds.
	Listening = 4 * time.Second
	// maxListed and maxName bound a list that a service names.
	maxListed = 200
	maxName   = 80
)

// Class says what an answer is worth.
type Class string

const (
	// Behaviour is what a service offers, allows or does. It cannot say one thing
	// and do another without breaking its own clients.
	Behaviour Class = "behaviour"
	// Announced is what a service says about itself. A distribution repairs
	// without changing it, and an administrator can write anything there.
	Announced Class = "announced"
)

// Kinds of questions.
const (
	KindTLS      = "tls-offer"
	KindSSH      = "ssh-offer"
	KindHTTP     = "http-request"
	KindGreeting = "greeting"
	KindDatabase = "database-question"
)

// Services that can be asked.
const (
	ServiceSSH      = "ssh"
	ServiceTLS      = "tls"
	ServiceHTTP     = "http"
	ServiceHTTPS    = "https"
	ServiceWeb      = "web" // in content only: http or https
	ServiceSMTP     = "smtp"
	ServiceOpenWire = "openwire"
	ServiceMongoDB  = "mongodb"
)

// Question is one entry of the closed list: what is sent, what is read, and why
// it cannot do harm.
type Question struct {
	Kind     string           `json:"kind"`
	Name     string           `json:"name,omitempty"`
	Services []string         `json:"services"`
	Sends    string           `json:"sends"`
	Harmless string           `json:"harmless"`
	Fields   map[string]Class `json:"fields"`
}

// Catalogue is every question there is. The file
// pipeline/provaforge/forge/questions.json is written from it, and a test compares
// both. A question that is not here cannot be asked.
func Catalogue() []Question {
	return []Question{
		{
			Kind: KindSSH, Services: []string{ServiceSSH},
			Sends:    "The identification line of an SSH client, and a message that ends the connection.",
			Harmless: "The server sends its lists to everybody before any key is exchanged. No key exchange begins and no account is named.",
			Fields: map[string]Class{
				"software": Announced, "kex": Behaviour, "host_keys": Behaviour, "ciphers": Behaviour, "macs": Behaviour,
			},
		},
		{
			Kind: KindTLS, Services: []string{ServiceTLS, ServiceHTTPS},
			Sends:    "The first message of a TLS client with one version and one group of ciphers, and a message that ends the connection.",
			Harmless: "Every client begins like this. The connection ends after the first answer, before a key is made and before data.",
			Fields:   map[string]Class{"accepted": Behaviour, "version": Behaviour, "cipher": Behaviour},
		},
		{
			Kind: KindHTTP, Services: []string{ServiceHTTP, ServiceHTTPS},
			Sends:    "One request GET, HEAD or OPTIONS for a page of a short list, without a body, a query, a cookie or a header of the author.",
			Harmless: "These methods read. The list has the first page and a page that nobody has, so nothing can be started. Redirects are not followed.",
			Fields:   map[string]Class{"status": Behaviour, "allow": Behaviour, "version": Announced},
		},
		{
			Kind: KindGreeting, Name: "smtp", Services: []string{ServiceSMTP},
			Sends:    "QUIT, after the server has greeted.",
			Harmless: "The server speaks first. The session ends in the way of the protocol before a sender or a receiver is named.",
			Fields:   map[string]Class{"software": Announced, "version": Announced},
		},
		{
			Kind: KindGreeting, Name: "openwire", Services: []string{ServiceOpenWire},
			Sends:    "Nothing.",
			Harmless: "The broker tells its name, version and format to everybody who connects. The connection is closed after it.",
			Fields:   map[string]Class{"software": Announced, "version": Announced},
		},
		{
			Kind: KindDatabase, Name: "mongodb-hello", Services: []string{ServiceMongoDB},
			Sends:    "The command hello with the names of three ways to compress, as each driver does.",
			Harmless: "Every driver sends it first, before a login. It reads no data of anybody and is not compressed itself.",
			Fields:   map[string]Class{"compression": Behaviour},
		},
		{
			Kind: KindDatabase, Name: "mongodb-version", Services: []string{ServiceMongoDB},
			Sends:    "The command buildInfo, as the shell of MongoDB does after it has connected.",
			Harmless: "It answers with the version of the program. It reads no data of anybody. A server that wants a login for it says so, and nothing more is tried.",
			Fields:   map[string]Class{"version": Announced},
		},
	}
}

// Allowed is a page that a question can ask for, and why that is harmless.
type Allowed struct {
	Path     string `json:"path"`
	Harmless string `json:"harmless"`
}

// NoPage is a page that nobody has.
const NoPage = "/provaset-no-such-page"

// Pages is every page that is ever asked for. Content chooses one of them, and a new
// one is a change of the scanner with a reason. So no text of content is sent.
func Pages() []Allowed {
	return []Allowed{
		{NoPage, "Nobody has it. The server answers itself, and no application is reached that could do something."},
		{"/", "The first page, which every browser and every monitoring system asks for."},
		{"/index.html", "A file that is read. Servers hand it out without a program behind it."},
	}
}

// find returns the entry of a question.
func find(kind, name string) (Question, bool) {
	for _, q := range Catalogue() {
		if q.Kind == kind && q.Name == name {
			return q, true
		}
	}
	return Question{}, false
}

// servicesOf turns the service of a test into those a target can name.
func servicesOf(service string) []string {
	switch service {
	case ServiceWeb:
		return []string{ServiceHTTP, ServiceHTTPS}
	case ServiceTLS: // a web server behind TLS makes the same offers
		return []string{ServiceTLS, ServiceHTTPS}
	}
	return []string{service}
}

// Services returns what a target can name.
func Services() []string {
	return []string{ServiceSSH, ServiceTLS, ServiceHTTP, ServiceHTTPS, ServiceSMTP, ServiceOpenWire, ServiceMongoDB}
}

// neverPorts are refused whatever a target or a rule says: controllers (S7, Modbus,
// IEC 60870-5-104, OPC UA, HART, DNP3, PROFINET, EtherNet/IP) and the two ports of
// printers where every byte is printed (docs/PLATFORMS.md 3.7, the list of
// internal/outside/sweep on the branch platforms). Behind them stand the ports of more
// controllers and buildings (GE, Codesys, Niagara, PCWorx, ProConOS, Omron, BACnet), of
// patient data (DICOM, HL7), of tank gauges, and the other ports of print servers.
// 2222 is not among them: many SSH servers use it, and only a person who names the
// service gets there.
var neverPorts = []int{102, 502, 2404, 4840, 5094, 20000, 34964, 44818, 515, 9100,
	789, 1911, 1962, 2455, 4911, 9600, 18245, 18246, 20547, 47808, 104, 2575, 11112, 10001, 9101, 9102, 9103, 9104, 9105, 9106, 9107}

// NeverPort reports whether a port is never touched.
func NeverPort(port int) bool { return slices.Contains(neverPorts, port) }

// tlsVersions and tlsCiphers are the names that a TLS offer can have. A name stands
// for numbers of the standards, so content cannot offer anything else.
var tlsVersions = map[string]uint16{"ssl3": 0x0300, "tls1.0": 0x0301, "tls1.1": 0x0302, "tls1.2": 0x0303}

var tlsCiphers = map[string][]uint16{
	// RSA, DHE and ECDHE with 3DES in CBC mode
	"3des": {0x000a, 0x0016, 0xc012, 0xc008},
	// RSA and ECDHE with RC4
	"rc4": {0x0004, 0x0005, 0xc011, 0xc007},
	// keys of 40 bits for the export of long ago
	"export": {0x0003, 0x0006, 0x0008, 0x0014},
	// what an ordinary client of TLS 1.2 offers
	"usual": {0xc02f, 0xc030, 0xc02b, 0xc02c, 0xc013, 0xc014, 0xc009, 0xc00a, 0x009c, 0x009d, 0x002f, 0x0035},
}

var tlsCipherNames = map[uint16]string{
	0x000a: "RSA_3DES_EDE_CBC_SHA", 0x0016: "DHE_RSA_3DES_EDE_CBC_SHA", 0xc012: "ECDHE_RSA_3DES_EDE_CBC_SHA", 0xc008: "ECDHE_ECDSA_3DES_EDE_CBC_SHA",
	0x0004: "RSA_RC4_128_MD5", 0x0005: "RSA_RC4_128_SHA", 0xc011: "ECDHE_RSA_RC4_128_SHA", 0xc007: "ECDHE_ECDSA_RC4_128_SHA",
	0x0003: "RSA_EXPORT_RC4_40_MD5", 0x0006: "RSA_EXPORT_RC2_CBC_40_MD5", 0x0008: "RSA_EXPORT_DES40_CBC_SHA", 0x0014: "DHE_RSA_EXPORT_DES40_CBC_SHA",
}
