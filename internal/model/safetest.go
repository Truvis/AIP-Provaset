package model

// SafeTest is what a detection can learn about a service from outside without
// any effect on it (docs/SAFE_TESTS.md). Content chooses questions by name from
// the closed list of package safetest and says which answers belong to a flawed
// service. It holds no code and no bytes that are sent.
type SafeTest struct {
	// Service is the kind of service that is asked, for example "ssh".
	Service string `json:"service"`
	// Questions are asked one after the other. At most three.
	Questions []SafeQuestion `json:"questions"`
	// Flawed says which answers a flawed service gives.
	Flawed SafeCondition `json:"flawed"`
	// Repaired says which answers only a repaired service gives. Nil when no
	// vendor and no source code says that an answer decides. A test that sees
	// nothing then proves nothing.
	Repaired *SafeCondition `json:"repaired,omitempty"`
	// CannotTell names what the answers leave open, in words for people.
	CannotTell []string `json:"cannot_tell"`
}

// SafeQuestion is one question of the closed list.
type SafeQuestion struct {
	ID   string `json:"id"`
	Kind string `json:"kind"`
	// Name chooses the greeting or the question to a database.
	Name string `json:"name,omitempty"`
	// HTTP is set for the kind http-request, TLS for the kind tls-offer.
	HTTP *SafeRequest `json:"http,omitempty"`
	TLS  *SafeOffer   `json:"tls,omitempty"`
}

// SafeRequest is one request for a page. It has no body, no query and no header
// of the author.
type SafeRequest struct {
	Method string `json:"method"` // GET, HEAD or OPTIONS
	Path   string `json:"path"`
	// VersionFrom says where Version is looked for: the name of a response
	// header, or "page". Empty when no version is read.
	VersionFrom string `json:"version_from,omitempty"`
	// Version is an RE2 expression with one group, which holds the version.
	Version string `json:"version,omitempty"`
}

// SafeOffer is a TLS version and a group of ciphers, both by name.
type SafeOffer struct {
	Version string `json:"version"`
	Ciphers string `json:"ciphers"`
}

// SafeCondition is true when one of its alternatives is.
type SafeCondition struct {
	Any []SafeAlternative `json:"any"`
	// Evidence are the sentences behind it.
	Evidence []Quote `json:"evidence"`
}

// SafeAlternative is true when all of its clauses are.
type SafeAlternative struct {
	All []SafeClause `json:"all"`
	// Decides names who says that this answer decides: "vendor", or "repair"
	// for the source code of the repair. Empty when nobody does.
	Decides string `json:"decides,omitempty"`
}

// SafeClause compares one field of one answer.
type SafeClause struct {
	Question string   `json:"question"`
	Field    string   `json:"field"`
	Op       string   `json:"op"`
	Values   []string `json:"values,omitempty"`
	// Ranges are for the operator in_range: introduced <= version < fixed.
	Ranges []SafeRange `json:"ranges,omitempty"`
}

// SafeRange is a range of versions of the project. An empty bound is open.
type SafeRange struct {
	Introduced string `json:"introduced,omitempty"`
	Fixed      string `json:"fixed,omitempty"`
}

// Outcomes of a harmless test on one service.
const (
	SafeSeen     = "seen"             // the answers are those of a flawed service
	SafeNotSeen  = "not_seen"         // they are not. That proves nothing
	SafeRepaired = "service_repaired" // an answer that only a repaired service gives, for this service alone
	SafeNoAnswer = "no_answer"        // the service did not give a usable answer
	SafeNotAsked = "not_asked"        // nothing was sent, Reason says why
)

// SafeOutcomes returns every outcome.
func SafeOutcomes() []string {
	return []string{SafeSeen, SafeNotSeen, SafeRepaired, SafeNoAnswer, SafeNotAsked}
}

// SafeTestResult is what one harmless test said about one service. A report lists
// all of them, because a test that saw nothing must not look like a clean result.
type SafeTestResult struct {
	Detection string `json:"detection"`
	Outcome   string `json:"outcome"`
	Reason    string `json:"reason"`
	// Answers are the fields that the test read, never the text of a page.
	Answers []FactValue `json:"answers"`
}
