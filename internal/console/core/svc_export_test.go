package core

import "time"

// What the tests of the services in package core_test change.

func SetQueryTimeout(d time.Duration) (restore func()) {
	old := queryTimeout
	queryTimeout = d
	return func() { queryTimeout = old }
}

func SetChangePart(n int) (restore func()) {
	old := changePart
	changePart = n
	return func() { changePart = old }
}

func SetSheetRows(n int) (restore func()) {
	old := maxSheetRows
	maxSheetRows = n
	return func() { maxSheetRows = old }
}

// WriteReviewer is writeReviewer.
var WriteReviewer = writeReviewer
