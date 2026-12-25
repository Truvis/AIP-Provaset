package store

import (
	"context"
	"database/sql"
	"errors"

	"github.com/glebarez/go-sqlite"

	"provaset/internal/console/core"
)

// SQLite result codes that are told apart (sqlite.org/rescode.html). The
// driver exports them only from a package of generated code.
const (
	sqliteBusy              = 5
	sqliteFull              = 13
	sqliteNotADB            = 26
	sqliteConstraintForeign = 787
	sqliteConstraintPrimary = 1555
	sqliteConstraintUnique  = 2067
	sqliteConstraintRowID   = 2579

	// primaryCode masks the primary code of an extended one.
	primaryCode = 0xff
)

// errNoSecret stops WalkSecrets from replacing a secret by nothing.
var errNoSecret = errors.New("a rewrapped secret is empty")

func hasCode(err error, codes ...int) bool {
	var e *sqlite.Error
	if !errors.As(err, &e) {
		return false
	}
	for _, c := range codes {
		if e.Code() == c || c <= primaryCode && e.Code()&primaryCode == c {
			return true
		}
	}
	return false
}

func busy(err error) bool { return hasCode(err, sqliteBusy) }

func unique(err error) bool {
	return hasCode(err, sqliteConstraintUnique, sqliteConstraintPrimary, sqliteConstraintRowID)
}

func foreign(err error) bool { return hasCode(err, sqliteConstraintForeign) }

// translate turns an error of the driver into one of core. Errors that have a
// code already, and errors of the caller, pass unchanged.
func translate(err error) error {
	var known *core.Error
	switch {
	case err == nil, errors.As(err, &known), errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return err
	case errors.Is(err, sql.ErrNoRows):
		return &core.Error{Code: core.CodeNotFound, Message: "This does not exist, or no longer.", Err: err}
	case unique(err):
		return &core.Error{Code: core.CodeConflict, Message: "This exists already.", Err: err}
	case foreign(err):
		return &core.Error{Code: core.CodeConflict, Message: "Something else still uses this, or what it refers to is gone.", Err: err}
	case busy(err):
		return &core.Error{Code: core.CodeUnavailable, Message: "The database is busy. Try again in a moment.", Err: err}
	case hasCode(err, sqliteFull):
		return &core.Error{Code: core.CodeUnavailable, Message: "The disk of the console is full.", Err: err}
	}
	return err
}

// taken replaces a uniqueness error by a message that names the value.
func taken(err error, field, format string, args ...any) error {
	if !unique(err) {
		return translate(err)
	}
	e := core.Conflictf(format, args...)
	e.Field, e.Err = field, err
	return e
}

// missing replaces "no rows" by a message that names the kind of object.
func missing(err error, what string) error {
	if errors.Is(err, sql.ErrNoRows) {
		e := core.NotFoundf("This %s does not exist, or no longer.", what)
		e.Err = err
		return e
	}
	return translate(err)
}
