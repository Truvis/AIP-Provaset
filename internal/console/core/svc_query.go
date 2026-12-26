package core

import (
	"context"
	"errors"
	"time"
)

// QueryTimeout is how long a page or an API call waits for a list (decision
// U14). A filter that takes longer is stopped, so that a few of them cannot
// keep every connection to the database busy.
const QueryTimeout = 10 * time.Second

// queryTimeout is QueryTimeout. Tests shorten it.
var queryTimeout = QueryTimeout

// query runs one or more queries on one snapshot for a person who waits.
func query[T any](ctx context.Context, s Store, f func(ctx context.Context, r Reader) (T, error)) (T, error) {
	limited, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	var out T
	err := s.View(limited, func(r Reader) (err error) {
		out, err = f(limited, r)
		return err
	})
	if err != nil && ctx.Err() == nil && errors.Is(limited.Err(), context.DeadlineExceeded) {
		var none T
		return none, &Error{Code: CodeUnavailable, Message: "This took longer than 10 seconds and was stopped. Choose fewer findings, for example with a tag or a priority, or try again when no scan is running.", Err: err}
	}
	return out, err
}

// clock returns now, or the time of the system when a service was made
// without one.
func clock(now func() time.Time) func() time.Time {
	if now == nil {
		return time.Now
	}
	return now
}

// checkID refuses text that cannot be an id before the store is asked.
func checkID(id, what string) error {
	if !ValidID(id) {
		return NotFoundf("This %s does not exist, or no longer.", what)
	}
	return nil
}

// Tell passes a notice on. A console without notifications has a Notifier that
// answers "not implemented", and that must not undo the change that the notice
// is about.
func Tell(ctx context.Context, n Notifier, tx Tx, notice Notice) error {
	if n == nil {
		return nil
	}
	if err := n.Notify(ctx, tx, notice); err != nil && !errors.Is(err, ErrNotImplemented) {
		return err
	}
	return nil
}
