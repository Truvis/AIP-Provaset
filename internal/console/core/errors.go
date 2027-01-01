package core

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"provaset/internal/model"
)

// Code says what kind of problem an Error is. The JSON API sends it as
// error.code, so a value never changes its meaning once it was released.
type Code string

const (
	// CodeInvalid: the input is wrong. Field names the part, when there is one.
	CodeInvalid Code = "invalid"
	// CodeNotFound: there is no such object, or the principal may not know
	// that there is one.
	CodeNotFound Code = "not_found"
	// CodeMethod: the address exists and does not take this HTTP method.
	CodeMethod Code = "method_not_allowed"
	// CodeConflict: the input is fine and the state of the system does not
	// allow it: a name is taken, a credential is in use, a scan has ended.
	CodeConflict Code = "conflict"
	// CodeUnauthenticated: no session or token, or one that is no longer good.
	CodeUnauthenticated Code = "unauthenticated"
	// CodeCodeRequired: the password was right and the one-time code is missing.
	CodeCodeRequired Code = "code_required"
	// CodeAccountIncomplete: the user has to set a new password or set up
	// one-time codes before anything else.
	CodeAccountIncomplete Code = "account_incomplete"
	// CodeForbidden: the principal is known and lacks the role.
	CodeForbidden Code = "forbidden"
	// CodeProofRequired: the action asks for a fresh proof of identity.
	CodeProofRequired Code = "proof_required"
	// CodeSetupRequired: the console has no user yet.
	CodeSetupRequired Code = "setup_required"
	// CodeTooMany: slow down. RetryAfter says for how long.
	CodeTooMany Code = "too_many_requests"
	// CodeTooLarge: the input is over a size limit.
	CodeTooLarge Code = "too_large"
	// CodeUnavailable: a part the action needs does not answer right now.
	CodeUnavailable Code = "unavailable"
	// CodeNotImplemented: this part of the console is not built yet, or is
	// switched off in the configuration.
	CodeNotImplemented Code = "not_implemented"
	// CodeInternal: a defect or a failure of the console itself.
	CodeInternal Code = "internal"
)

// Codes returns every code. The API description and the tests use it.
func Codes() []Code {
	return []Code{
		CodeInvalid, CodeNotFound, CodeMethod, CodeConflict, CodeUnauthenticated, CodeCodeRequired,
		CodeAccountIncomplete, CodeForbidden, CodeProofRequired, CodeSetupRequired,
		CodeTooMany, CodeTooLarge, CodeUnavailable, CodeNotImplemented, CodeInternal,
	}
}

// Error is an error that a user may read. Message says what happened and what
// to do, without a secret and without internals. Err is the cause for the
// log. It is never shown.
type Error struct {
	Code    Code
	Message string
	// Field is the input field the problem is in, by the name it has in the
	// form and in the API. Empty when it is not about one field.
	Field string
	// Fields has every problem of the input when there is more than one. The
	// first one is Field and Message. Problems makes such an error, and
	// FieldErrors reads both kinds.
	Fields []FieldError
	// RetryAfter is set with CodeTooMany, and after a wrong password or code
	// when the next try has to wait.
	RetryAfter time.Duration
	Err        error
}

// FieldError is one problem of an input.
type FieldError struct {
	// Field is "" when the problem is not about one field.
	Field   string `json:"field"`
	Message string `json:"message"`
}

// FieldErrors returns every problem of an error with CodeInvalid, for a form
// that shows each one next to its field. It is empty for other errors.
func (e *Error) FieldErrors() []FieldError {
	switch {
	case e.Code != CodeInvalid:
		return []FieldError{}
	case len(e.Fields) > 0:
		return e.Fields
	}
	return []FieldError{{e.Field, e.Message}}
}

// Problems collects what is wrong with an input, so that a person sees all of
// it at once.
type Problems struct {
	list  []FieldError
	other error
}

// Addf adds a problem. A field keeps its first one.
func (p *Problems) Addf(field, format string, args ...any) {
	p.Add(Invalidf(field, format, args...))
}

// Add adds the result of another check. An error that is not about the input
// wins over all others.
func (p *Problems) Add(err error) {
	var e *Error
	switch {
	case err == nil:
	case errors.As(err, &e) && e.Code == CodeInvalid:
		for _, f := range e.FieldErrors() {
			if f.Field == "" || !p.Has(f.Field) {
				p.list = append(p.list, f)
			}
		}
	case p.other == nil:
		p.other = err
	}
}

// Has reports whether a field has a problem already.
func (p *Problems) Has(field string) bool {
	return slices.ContainsFunc(p.list, func(f FieldError) bool { return f.Field == field })
}

// Err returns all problems as one *Error, or nil.
func (p *Problems) Err() error {
	switch {
	case p.other != nil:
		return p.other
	case len(p.list) == 0:
		return nil
	}
	e := &Error{Code: CodeInvalid, Field: p.list[0].Field, Message: p.list[0].Message}
	if len(p.list) > 1 {
		e.Fields = p.list
	}
	return e
}

// Error is the text for a log line. A page or an API answer shows Message.
func (e *Error) Error() string {
	s := string(e.Code) + ": " + e.Message
	if e.Field != "" {
		s = string(e.Code) + " (" + e.Field + "): " + e.Message
	}
	if n := len(e.Fields); n > 1 {
		s += fmt.Sprintf(" (and %d more)", n-1)
	}
	if e.Err != nil {
		s += ": " + e.Err.Error()
	}
	return s
}

func (e *Error) Unwrap() error { return e.Err }

// Is makes errors.Is(err, core.ErrNotFound) true for every error of that
// code. A target with a message or a field matches only itself.
func (e *Error) Is(target error) bool {
	t, ok := target.(*Error)
	return ok && t.Code == e.Code && t.Message == "" && t.Field == ""
}

// Targets for errors.Is, one per code that callers branch on.
var (
	ErrInvalid         = &Error{Code: CodeInvalid}
	ErrNotFound        = &Error{Code: CodeNotFound}
	ErrConflict        = &Error{Code: CodeConflict}
	ErrUnauthenticated = &Error{Code: CodeUnauthenticated}
	ErrForbidden       = &Error{Code: CodeForbidden}
	ErrProofRequired   = &Error{Code: CodeProofRequired}
	ErrUnavailable     = &Error{Code: CodeUnavailable}
	ErrNotImplemented  = &Error{Code: CodeNotImplemented}
)

// Invalidf is a problem with the input. field may be empty.
func Invalidf(field, format string, args ...any) *Error {
	return &Error{Code: CodeInvalid, Field: field, Message: fmt.Sprintf(format, args...)}
}

// NotFoundf says that something does not exist.
func NotFoundf(format string, args ...any) *Error {
	return &Error{Code: CodeNotFound, Message: fmt.Sprintf(format, args...)}
}

// Forbiddenf says that somebody may not do this, in words that say why.
func Forbiddenf(format string, args ...any) *Error {
	return &Error{Code: CodeForbidden, Message: fmt.Sprintf(format, args...)}
}

// Conflictf says that the state of the system does not allow the action.
func Conflictf(format string, args ...any) *Error {
	return &Error{Code: CodeConflict, Message: fmt.Sprintf(format, args...)}
}

// NotImplemented names a part that is not built yet.
func NotImplemented(part string) *Error {
	return &Error{Code: CodeNotImplemented, Message: part + " is not available in this build."}
}

// Internal wraps a failure that the user can do nothing about. The cause goes
// to the log only.
func Internal(err error) *Error {
	return &Error{
		Code:    CodeInternal,
		Message: "Something went wrong inside the console. The log of the console has the details.",
		Err:     err,
	}
}

// NotStored reports whether something could not be written for want of room. That a
// session, a token or the key of a screen was used is no reason to refuse a request that
// only reads. A session ends earlier then, and never later.
func NotStored(err error) bool {
	e := AsError(err)
	return e != nil && e.Code == CodeUnavailable
}

// AsError returns err as an *Error. An error of any other type becomes an
// internal one, so that its text cannot reach a user by accident. It returns
// nil for nil.
func AsError(err error) *Error {
	if err == nil {
		return nil
	}
	var e *Error
	if errors.As(err, &e) {
		return e
	}
	return Internal(err)
}

// TraceWhy is the cause of the error as a log of a scan has it, "" for one that it
// has no word for. The dialer refuses an address with a rule, and a host key that
// nobody has approved ends a login before it begins.
func (e *Error) TraceWhy() string {
	switch {
	case errors.Is(e, ErrHostKeyChanged):
		return model.WhyKeyChanged
	case errors.Is(e, ErrHostKeyNotApproved):
		return model.WhyKeyWaits
	case e.Code == CodeForbidden:
		return model.WhyDenied
	}
	return ""
}
