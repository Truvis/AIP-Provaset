package core

import (
	"context"
	"time"
)

// Client is what is known about the other end of a request.
type Client struct {
	// Address is the client address after the proxy rules were applied.
	Address   string
	UserAgent string
}

// SignIn is a session that was just made or replaced. The web layer sets the
// cookie from it. Value exists only here: the store has its hash.
type SignIn struct {
	Value     string
	ExpiresAt time.Time
	Principal Principal
}

// SetupRequest is the form of the first start.
type SetupRequest struct {
	// Token is the one-time token from the log of the console.
	Token       string
	Name        string
	DisplayName string
	Password    string
}

// Setup claims a console that has no user yet (CONSOLE.md section 5, "First
// start"). internal/console/auth implements it.
//
//console:service
type Setup interface {
	// Needed reports whether the console has no user. The router asks before
	// every request, so the answer is cached once it is false.
	Needed(ctx context.Context) (bool, error)
	// Begin makes the one-time token when setup is needed. The console prints
	// it to standard error. It returns "" when a user exists.
	Begin(ctx context.Context) (string, error)
	// CreateAdmin checks the token, makes the first admin and signs it in.
	// It works once. Wrong tokens are throttled like wrong passwords.
	CreateAdmin(ctx context.Context, in SetupRequest, c Client) (SignIn, error)
}

// TOTPEnrolment is shown once while one-time codes are set up.
type TOTPEnrolment struct {
	// Secret is the base32 text to type into an authenticator app.
	Secret string
	// URL is the otpauth:// address for the same secret.
	URL string
}

// Auth signs people in and out and turns a cookie or a token into a
// principal. internal/console/auth implements it.
//
//console:service
type Auth interface {
	// Login checks name and password. When the user has one-time codes the
	// returned principal has Pending "code", and only LoginCode and Logout
	// accept its session.
	Login(ctx context.Context, name, password string, c Client) (SignIn, error)
	// LoginCode finishes a login with a one-time code or a recovery code. The
	// session gets a new id.
	LoginCode(ctx context.Context, p Principal, code string, c Client) (SignIn, error)
	Logout(ctx context.Context, p Principal) error
	// SignOutEverywhere ends every session of the user, this one included.
	SignOutEverywhere(ctx context.Context, p Principal) error
	// Session looks a cookie value up and enforces both time limits. With
	// extend false the request does not count as activity.
	Session(ctx context.Context, value string, c Client, extend bool) (Principal, error)
	// Token looks an API token up. The roles are those of the token that its
	// owner still has.
	Token(ctx context.Context, value string, c Client) (Principal, error)
	// Prove checks the password again and makes the proof of identity fresh.
	Prove(ctx context.Context, p Principal, password string) (Principal, error)
	// ChangePassword needs the current password, ends every session of the
	// user and returns a new one.
	ChangePassword(ctx context.Context, p Principal, current, next string, c Client) (SignIn, error)
	// BeginTOTP makes a secret and keeps it until ConfirmTOTP gets a code
	// that fits. ConfirmTOTP returns the ten recovery codes, once.
	BeginTOTP(ctx context.Context, p Principal) (TOTPEnrolment, error)
	ConfirmTOTP(ctx context.Context, p Principal, code string) ([]string, error)
	// DisableTOTP and NewRecoveryCodes need a fresh proof of identity.
	DisableTOTP(ctx context.Context, p Principal) error
	NewRecoveryCodes(ctx context.Context, p Principal) ([]string, error)
}

// Session is a stored session. The store never sees the cookie value.
type Session struct {
	Hash      [32]byte
	UserID    string
	CreatedAt time.Time
	// LastSeenAt is the last request that counted as activity.
	LastSeenAt time.Time
	// ExpiresAt is the absolute limit.
	ExpiresAt time.Time
	// ProofAt is when the password was last given in this session.
	ProofAt time.Time
	// CodePending is true between the password and the one-time code.
	CodePending bool
	UserAgent   string
	Address     string
}

// SessionReader reads sessions.
type SessionReader interface {
	Session(ctx context.Context, hash [32]byte) (Session, error)
	SessionsOfUser(ctx context.Context, userID string) ([]Session, error)
}

// SessionWriter changes sessions.
type SessionWriter interface {
	InsertSession(ctx context.Context, s Session) error
	// TouchSession records activity.
	TouchSession(ctx context.Context, hash [32]byte, at time.Time) error
	SetSessionProof(ctx context.Context, hash [32]byte, at time.Time) error
	DeleteSession(ctx context.Context, hash [32]byte) error
	// DeleteSessionsOfUser returns how many it ended.
	DeleteSessionsOfUser(ctx context.Context, userID string) (int, error)
	// DeleteOldSessions removes sessions past their absolute limit at now and
	// those without activity since idleSince.
	DeleteOldSessions(ctx context.Context, now, idleSince time.Time) (int, error)
}

// APIToken is a token as a list shows it.
type APIToken struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// Prefix is the start of the token, so that a person can tell tokens
	// apart. It is not enough to guess the rest.
	Prefix string `json:"prefix"`
	Roles  Roles  `json:"roles"`
	// UserID is the user who made the token. Deleting the user deletes it.
	UserID     string    `json:"user_id"`
	UserName   string    `json:"user_name"`
	CreatedAt  time.Time `json:"created_at"`
	ExpiresAt  time.Time `json:"expires_at"`
	LastUsedAt time.Time `json:"last_used_at,omitzero"`
	RevokedAt  time.Time `json:"revoked_at,omitzero"`
}

// NewToken is the input for a new API token.
type NewToken struct {
	Name string
	// Roles must be roles that the creator has.
	Roles     Roles
	ExpiresAt time.Time
}

// Tokens manages API tokens. All methods need admin, Create also a fresh
// proof of identity. internal/console/auth implements it.
//
//console:service
type Tokens interface {
	List(ctx context.Context, p Principal, page Page) (List[APIToken], error)
	// Create returns the token text once.
	Create(ctx context.Context, p Principal, in NewToken) (APIToken, string, error)
	Revoke(ctx context.Context, p Principal, id string) error
}

// TokenReader reads API tokens.
type TokenReader interface {
	APIToken(ctx context.Context, id string) (APIToken, error)
	// APITokenByHash also returns tokens that expired or were revoked: the
	// caller decides, and the audit log can name them.
	APITokenByHash(ctx context.Context, hash [32]byte) (APIToken, error)
	APITokens(ctx context.Context, page Page) (List[APIToken], error)
}

// TokenWriter changes API tokens.
type TokenWriter interface {
	InsertAPIToken(ctx context.Context, t APIToken, hash [32]byte) error
	TouchAPIToken(ctx context.Context, id string, at time.Time) error
	RevokeAPIToken(ctx context.Context, id string, at time.Time) error
}
