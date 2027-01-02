package core

import (
	"slices"
	"strings"
	"time"
)

// Role is one of the roles of CONSOLE.md section 5 and CONSOLE_NEXT.md N9. A
// user has a set of them.
type Role string

const (
	RoleViewer Role = "viewer"
	// RoleContributor works on the tasks and comments of the own teams. It
	// starts no scan of its own choice and changes no machine and no setting.
	RoleContributor Role = "contributor"
	RoleOperator    Role = "operator"
	RoleReviewer    Role = "reviewer"
	// RoleAuditor reads everything a viewer reads, and the audit log.
	RoleAuditor Role = "auditor"
	RoleAdmin   Role = "admin"
)

// AllRoles returns the roles in the order a page lists them.
func AllRoles() []Role {
	return []Role{RoleViewer, RoleContributor, RoleOperator, RoleReviewer, RoleAuditor, RoleAdmin}
}

// Valid reports whether r is a defined role.
func (r Role) Valid() bool { return slices.Contains(AllRoles(), r) }

// grants lists what each role includes besides itself. Admin includes
// operator and not reviewer (decision C6). What an auditor may do beyond a
// viewer, an admin may do too, but asks for by its own name.
var grants = map[Role][]Role{
	RoleViewer:      nil,
	RoleContributor: {RoleViewer},
	RoleOperator:    {RoleContributor, RoleViewer},
	RoleReviewer:    {RoleViewer},
	RoleAuditor:     {RoleViewer},
	RoleAdmin:       {RoleOperator, RoleContributor, RoleViewer},
}

// Roles is a set of roles as it was assigned. It is kept sorted and without
// repeats by ParseRoles.
type Roles []Role

// ParseRoles checks and normalises a list of role names.
func ParseRoles(names []string) (Roles, error) {
	var out Roles
	for _, n := range names {
		r := Role(strings.TrimSpace(n))
		if !r.Valid() {
			return nil, Invalidf("roles", "There is no role %q. The roles are viewer, contributor, operator, reviewer, auditor and admin.", Visible(n, 40))
		}
		if !slices.Contains(out, r) {
			out = append(out, r)
		}
	}
	slices.Sort(out)
	return out, nil
}

// Has reports whether the set grants role r, directly or because an assigned
// role includes it.
func (rs Roles) Has(r Role) bool {
	for _, have := range rs {
		if have == r || slices.Contains(grants[have], r) {
			return true
		}
	}
	return false
}

// HasAny reports whether the set grants at least one of the roles. It is
// false for an empty list.
func (rs Roles) HasAny(roles ...Role) bool {
	return slices.ContainsFunc(roles, rs.Has)
}

// Intersect returns the assigned roles of rs that other grants. An API token
// never has more than the user who made it has at the moment of use.
func (rs Roles) Intersect(other Roles) Roles {
	var out Roles
	for _, r := range rs {
		if other.Has(r) {
			out = append(out, r)
		}
	}
	return out
}

// PrincipalKind says who acts.
type PrincipalKind string

const (
	// KindUser is a person with a session.
	KindUser PrincipalKind = "user"
	// KindToken is an API token.
	KindToken PrincipalKind = "token"
	// KindSystem is the console itself: the scheduler, the engine, the
	// command line.
	KindSystem PrincipalKind = "system"
)

// ProofMaxAge is how long a proof of identity counts as fresh.
const ProofMaxAge = 10 * time.Minute

// Pending names what a signed-in user has to do before anything else.
type Pending string

const (
	PendingNothing Pending = ""
	// PendingCode: the password was right, the one-time code is outstanding.
	PendingCode Pending = "code"
	// PendingPassword: the password was set by somebody else and must change.
	PendingPassword Pending = "password"
	// PendingEnrolment: require_totp is on and the user has no one-time codes.
	PendingEnrolment Pending = "totp"
)

// Principal is who asks. The web layer makes one per request, the console
// makes one for itself with System. The zero value may do nothing.
type Principal struct {
	Kind PrincipalKind
	// ID is the user id or the token id. For the system it names the part.
	ID string
	// Name is what the audit log and "created by" show.
	Name string
	// DisplayName is what reports show instead of Name.
	DisplayName string
	Roles       Roles
	// UserID is the user behind a session or a token. Empty for the system.
	UserID string
	// SessionHash identifies the session in the store. Zero without one.
	SessionHash [32]byte
	// Address is the client address after the proxy rules were applied.
	Address string
	// ProofAt is when the user last proved who they are with the password.
	ProofAt time.Time
	Pending Pending
}

// System is the console acting on its own behalf. part names the component,
// for example "scheduler" or "command line". It has every role but reviewer:
// no review is ever recorded by a machine.
func System(part string) Principal {
	return Principal{Kind: KindSystem, ID: part, Name: part, Roles: Roles{RoleAdmin}}
}

// Require returns nil when the principal has at least one of the roles, else
// an error of code unauthenticated, account_incomplete or forbidden.
func (p Principal) Require(roles ...Role) error {
	if p.Kind == "" {
		return &Error{Code: CodeUnauthenticated, Message: "Sign in first."}
	}
	if err := p.pendingError(); err != nil {
		return err
	}
	if !p.Roles.HasAny(roles...) {
		return &Error{Code: CodeForbidden, Message: "Your account does not have the role for this. It needs " + roleList(roles) + "."}
	}
	return nil
}

// pendingError is the error for a user who has to do something else first.
func (p Principal) pendingError() error {
	switch p.Pending {
	case PendingNothing:
		return nil
	case PendingCode:
		return &Error{Code: CodeCodeRequired, Message: "Enter the one-time code to finish signing in."}
	case PendingPassword:
		return &Error{Code: CodeAccountIncomplete, Message: "Set a new password first. The current one was made for you."}
	}
	return &Error{Code: CodeAccountIncomplete, Message: "Set up one-time codes first. This console requires them for your role."}
}

// RequireProof returns nil when the user proved their identity less than
// ProofMaxAge ago. A token cannot prove anything, so it is always refused.
// The system needs no proof.
func (p Principal) RequireProof(now time.Time) error {
	switch p.Kind {
	case KindSystem:
		return nil
	case KindToken:
		return &Error{Code: CodeProofRequired, Message: "An API token cannot do this. Sign in to the console and confirm it with your password."}
	}
	age := now.Sub(p.ProofAt)
	if p.ProofAt.IsZero() || age > ProofMaxAge || age < 0 {
		return &Error{Code: CodeProofRequired, Message: "Enter your password again to do this."}
	}
	return nil
}

// Actor is the principal as it is written into a record.
func (p Principal) Actor() Actor {
	return Actor{Kind: p.Kind, ID: p.ID, Name: p.Name, DisplayName: p.DisplayName}
}

func roleList(roles []Role) string {
	names := make([]string, len(roles))
	for i, r := range roles {
		names[i] = string(r)
	}
	return strings.Join(names, " or ")
}

// Actor names who did something, in "created by", in the history and in the
// audit log. The name is a copy: it stays when the user is deleted.
type Actor struct {
	Kind PrincipalKind `json:"kind"`
	ID   string        `json:"id"`
	Name string        `json:"name"`
	// DisplayName is the name for reports. "" for a token and the system.
	DisplayName string `json:"display_name,omitempty"`
}

// Public is the name of the actor in a report. It is never a login name.
func (a Actor) Public() string {
	switch {
	case a.DisplayName != "":
		return a.DisplayName
	case a.IsZero():
		return ""
	case a.Kind == KindSystem:
		return "Console"
	case a.Kind == KindToken:
		return "API"
	}
	return "A user without a display name"
}

// IsZero reports whether nobody is named.
func (a Actor) IsZero() bool { return a == Actor{} }
