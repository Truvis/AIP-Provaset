package model

import "time"

// TestClass says how far a real test goes (docs/REAL_TESTS.md section 4).
type TestClass string

const (
	// ClassAsks is an ordinary request or system call, as any normal program makes it.
	ClassAsks TestClass = "asks"
	// ClassTouches is unusual and harmless input to the program that has the flaw.
	ClassTouches TestClass = "touches"
)

// TryResult is what a real test found out about its door.
type TryResult string

const (
	TryOpen TryResult = "open"
	// TryShut holds for the door that was tried, as the account that tried it, from the
	// place where it was tried, at that moment. It closes nothing and lowers nothing.
	TryShut       TryResult = "shut"
	TryNotChecked TryResult = "not_checked"
)

// Tried is a real test that was meant for a machine, with everything that a person
// needs to do it again. It holds no secret: no step sends one, and no field of an
// answer can carry one.
type Tried struct {
	Test    string    `json:"test"`
	Version int       `json:"version"`
	Title   string    `json:"title"`
	Door    string    `json:"door"`
	Class   TestClass `json:"class"`
	Result  TryResult `json:"result"`
	// Text is the sentence of the test for this result, and ShutBy the setting that
	// shuts the door.
	Text   string `json:"text,omitempty"`
	ShutBy string `json:"shut_by,omitempty"`
	// Doubt is why another program than the one with the flaw may have answered. Then the
	// result does not change the answer of a finding.
	Doubt string `json:"doubt,omitempty"`
	// Reason says why nothing was found out.
	Reason string `json:"reason,omitempty"`
	// As, From and To say who asked, from where and what.
	As   string `json:"as,omitempty"`
	From string `json:"from,omitempty"`
	To   string `json:"to,omitempty"`
	// At is the time of the first question. It is absent when nothing was asked.
	At       time.Time  `json:"at,omitzero"`
	TookMS   int64      `json:"took_ms"`
	Exchange []Exchange `json:"exchange"`
	// Repeat is a line that a person can type to see the same.
	Repeat string `json:"repeat,omitempty"`
	// Flaws are the findings of this machine that the test answers for.
	Flaws []string `json:"flaws"`
	// Reviewed is false for a test that no person has read, and for every one that
	// came with a key that may only add.
	Reviewed bool `json:"reviewed"`
	// Kept says why it could not be asked again. The result is then that of an earlier scan, and
	// At its time. A door that was open counts until a scan has asked once more.
	Kept string `json:"kept,omitempty"`
}

// Exchange is one step of a real test: what went out and what came back, in short.
type Exchange struct {
	Step    string              `json:"step"`
	Sent    string              `json:"sent"`
	Outcome string              `json:"outcome"`
	Got     map[string][]string `json:"got,omitempty"`
	Why     string              `json:"why,omitempty"`
}

// TriedDoor is what a finding carries of it. It has no time, so that two scans with the
// same answer are equal. The details stand once for the machine.
type TriedDoor struct {
	Test     string    `json:"test"`
	Door     string    `json:"door"`
	Result   TryResult `json:"result"`
	Text     string    `json:"text"`
	Reviewed bool      `json:"reviewed"`
}

// TestsInfo says what became of the real tests of the content.
type TestsInfo struct {
	// Loaded and Added are the numbers of usable tests: those in the part that persons
	// have read, and those that came with a key that may only add.
	Loaded int `json:"loaded"`
	Added  int `json:"added"`
	// Skipped names tests that were not loaded, with the reason.
	Skipped []SkippedDetection `json:"skipped,omitempty"`
	// Problems says why there are none at all, or why a part is missing.
	Problems []string `json:"problems,omitempty"`
}
