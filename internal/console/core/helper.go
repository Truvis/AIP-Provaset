package core

import (
	"slices"
	"time"
)

// HelperState is what the containers of compose.yaml are doing about the version
// data.
type HelperState string

const (
	HelperOff      HelperState = "off"      // nobody wants version data
	HelperWaiting  HelperState = "waiting"  // the first run has not begun
	HelperFetching HelperState = "fetching" // the lists are being read, or signed
	HelperCurrent  HelperState = "current"  // the last run was good
	HelperHeld     HelperState = "held"     // a list changed more than usual and waits for a person
	HelperFailed   HelperState = "failed"   // the last run brought nothing, or not everything
	HelperSilent   HelperState = "silent"   // the containers say nothing
)

// HelperStates returns every state.
func HelperStates() []HelperState {
	return []HelperState{HelperOff, HelperWaiting, HelperFetching, HelperCurrent, HelperHeld, HelperFailed, HelperSilent}
}

// Valid reports whether the state is known.
func (s HelperState) Valid() bool { return slices.Contains(HelperStates(), s) }

// HelperStatus is what the containers beside a console from compose.yaml say
// about the version data. They fetch and sign it, and the console cannot.
type HelperStatus struct {
	State HelperState `json:"state"`
	// Part is what is being fetched, for example "Packages of Linux
	// distributions", and Now the list that is being read.
	Part string `json:"part,omitempty"`
	Now  string `json:"now,omitempty"`
	// Since is when the run began that goes on, DoneAt when the last one with a
	// result ended, NextAt when the next one begins.
	Since  time.Time `json:"since,omitzero"`
	DoneAt time.Time `json:"done_at,omitzero"`
	NextAt time.Time `json:"next_at,omitzero"`
	// Problem is why a run failed or what it has held back.
	Problem string `json:"problem,omitempty"`
	// Version is the one of the helper. OtherVersion: the console has another.
	Version      string    `json:"version,omitempty"`
	OtherVersion bool      `json:"other_version"`
	WrittenAt    time.Time `json:"written_at,omitzero"`
}
