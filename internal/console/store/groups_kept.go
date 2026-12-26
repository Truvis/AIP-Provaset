package store

import (
	"encoding/json"
	"fmt"
	"slices"
	"sync"

	"provaset/internal/console/core"
)

// A list of findings, its filters and its groups ask the same questions about all
// open findings each time somebody opens or closes a group, or comes back. These
// answers are kept until something is written, and for half a minute at most: a
// date can pass without a change.
type keptAnswers struct {
	mu      sync.Mutex
	at      [2]int64 // the writes and the half minute that the answers belong to
	answers map[string]any
	size    int // the entries of all answers
}

const (
	// An entry takes about 120 bytes, so all of them have 25 MB at most.
	mostKept  = 200_000
	mostInOne = 30_000 // a longer list is asked for again
)

// keep returns the answer of a question about groups, which nobody changes. In a
// transaction that writes it always asks.
func keep[T any](t *tx, what string, f core.FindingFilter, by, then core.GroupBy, ask func() ([]T, error)) ([]T, error) {
	if t.kept == nil {
		return ask()
	}
	filter, err := json.Marshal(f)
	if err != nil {
		return nil, err
	}
	key := fmt.Sprint(what, " ", by, " ", then, " ", fewFindings, " ", string(filter))
	at := [2]int64{int64(t.writes), t.now.Unix() / 30}
	t.kept.mu.Lock()
	known, ok := t.kept.answers[key].([]T)
	ok = ok && t.kept.at == at
	t.kept.mu.Unlock()
	if ok {
		return slices.Clone(known), nil
	}
	list, err := ask()
	if err != nil || len(list) > mostInOne {
		return list, err
	}
	t.kept.mu.Lock()
	defer t.kept.mu.Unlock()
	if t.kept.at != at || t.kept.size+len(list) > mostKept {
		t.kept.at, t.kept.answers, t.kept.size = at, map[string]any{}, 0
	}
	if _, known := t.kept.answers[key]; !known {
		t.kept.answers[key] = slices.Clone(list)
		t.kept.size += len(list) + 1
	}
	return list, nil
}
