// Package engine runs the scans of the console. It has four parts, each with a
// loop of its own (core.Worker):
//
//   - Engine takes machines from the queue in the store, scans a bounded number
//     of them at the same time, and applies each result to the findings in one
//     transaction.
//   - Content holds the detection content that is in use, and pulls new one.
//   - Schedules starts the scans of schedules at their time.
//   - Keeper ends exceptions that ran out and deletes what is past its
//     retention time.
//
// It never decides a verdict. Every scan goes through internal/scan, every pull
// through internal/content, and what a result does to a finding is the pure
// function core.ApplyScan.
package engine
