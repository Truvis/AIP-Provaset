package core

import (
	"context"
	"strings"
	"time"
	"unicode/utf8"
)

// MaxUserName is the longest user name.
const MaxUserName = 64

// User is an account of the console as pages and API show it.
type User struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// DisplayName is the only name that reports show. The login name never
	// leaves the console.
	DisplayName string `json:"display_name"`
	Roles       Roles  `json:"roles"`
	// Disabled users cannot sign in, and their tokens do not work.
	Disabled bool `json:"disabled"`
	// MustChangePassword is set after somebody else set the password.
	MustChangePassword bool      `json:"must_change_password"`
	TOTPEnabled        bool      `json:"totp_enabled"`
	RecoveryCodesLeft  int       `json:"recovery_codes_left"`
	CreatedAt          time.Time `json:"created_at"`
	PasswordChangedAt  time.Time `json:"password_changed_at"`
	LastLoginAt        time.Time `json:"last_login_at,omitzero"`
}

// UserAuth is a user with everything a login needs. It stays inside
// internal/console/auth and the store.
type UserAuth struct {
	User
	// PasswordHash is the encoded hash with its parameters.
	PasswordHash string `json:"-"`
	TOTPSecret   Sealed `json:"-"`
	// TOTPLastStep is the last accepted time step. A step at or below it is
	// refused.
	TOTPLastStep int64 `json:"-"`
	// RecoveryHashes are the hashes of the codes that were not used yet.
	RecoveryHashes []string `json:"-"`
}

// CheckUserName accepts 1 to 64 letters, digits, dots, hyphens, underscores
// and at signs from ASCII, starting with a letter or digit. With this set two
// names that look the same are the same.
func CheckUserName(name string) error {
	if name == "" || len(name) > MaxUserName {
		return Invalidf("name", "A user name has 1 to %d characters.", MaxUserName)
	}
	for i := range len(name) {
		c := name[i]
		alnum := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
		if !alnum && (i == 0 || !strings.ContainsRune("._-@", rune(c))) {
			return Invalidf("name", "A user name has only the letters a to z, digits and . _ - @ and starts with a letter or a digit.")
		}
	}
	return nil
}

// MaxDisplayName is the longest display name.
const MaxDisplayName = 100

// CheckDisplayName trims a display name and checks it: one line of visible
// characters that is not the login name, because reports show it.
func CheckDisplayName(display, login string) (string, error) {
	display = strings.TrimSpace(display)
	if n := utf8.RuneCountInString(display); n == 0 || n > MaxDisplayName || Visible(display, 0) != display {
		return "", Invalidf("display_name", "A display name has 1 to %d visible characters.", MaxDisplayName)
	}
	if UserNameKey(display) == UserNameKey(login) {
		return "", Invalidf("display_name", "Reports show this name, so it must be another one than the login name.")
	}
	return display, nil
}

// UserNameKey is the form in which user names are compared.
func UserNameKey(name string) string { return strings.ToLower(name) }

// OneTimePasswordLife is how long a password that somebody else has set can
// be used to sign in and choose a new one (decision U14).
const OneTimePasswordLife = 48 * time.Hour

// NewUser is the input for a new account.
type NewUser struct {
	Name        string
	DisplayName string
	Roles       Roles
}

// UserChange is an edit of an account. A nil field stays as it is.
type UserChange struct {
	DisplayName *string
	Roles       *Roles
	Disabled    *bool
}

// Users manages accounts. All methods need admin, and the changes need a
// fresh proof of identity. internal/console/auth implements it.
//
// No method may leave the console without an enabled admin: disabling,
// deleting or demoting the last one is an error of code conflict.
//
//console:service
type Users interface {
	List(ctx context.Context, p Principal, page Page) (List[User], error)
	Get(ctx context.Context, p Principal, id string) (User, error)
	// Create makes an account with a one-time password, which is returned
	// once and must be changed at the first login.
	Create(ctx context.Context, p Principal, in NewUser) (User, string, error)
	// Update changes the display name, the roles or the disabled flag. The
	// last two end the sessions of the user.
	Update(ctx context.Context, p Principal, id string, in UserChange) (User, error)
	Delete(ctx context.Context, p Principal, id string) error
	// ResetPassword sets a one-time password, returns it once, and ends all
	// sessions of the user. user is an id or a name: the command line only
	// knows the name.
	ResetPassword(ctx context.Context, p Principal, user string) (string, error)
	// ResetTOTP switches one-time codes off for a user who lost the device.
	// user is an id or a name.
	ResetTOTP(ctx context.Context, p Principal, user string) error
	// Sessions lists where a user is signed in. EndSessions ends one session
	// by SessionInfo.ID, or all of the user when sessionID is "". It needs no
	// proof of identity: taking a right away must be quick.
	Sessions(ctx context.Context, p Principal, id string) ([]SessionInfo, error)
	// Admins returns the display names of the admins who can sign in, for
	// everybody with a role: somebody whose role is not enough is told whom to
	// ask.
	Admins(ctx context.Context, p Principal) ([]string, error)
	EndSessions(ctx context.Context, p Principal, id, sessionID string) error
}

// UserReader reads accounts.
type UserReader interface {
	User(ctx context.Context, id string) (User, error)
	// UserAuth and UserAuthByName return the login data. The name is compared
	// by UserNameKey.
	UserAuth(ctx context.Context, id string) (UserAuth, error)
	UserAuthByName(ctx context.Context, name string) (UserAuth, error)
	Users(ctx context.Context, page Page) (List[User], error)
	CountUsers(ctx context.Context) (int, error)
	// CountEnabledAdmins is what the rule about the last admin needs. Somebody who has a
	// one-time password and no own one yet does not count: it ends after two days.
	CountEnabledAdmins(ctx context.Context) (int, error)
}

// UserWriter changes accounts.
type UserWriter interface {
	// InsertUser stores a new account. A taken name is a conflict.
	InsertUser(ctx context.Context, u UserAuth) error
	// UpdateUser stores DisplayName, Roles, Disabled and MustChangePassword.
	UpdateUser(ctx context.Context, u User) error
	SetPassword(ctx context.Context, id, hash string, mustChange bool, at time.Time) error
	// UpgradePasswordHash replaces the hash of an unchanged password.
	UpgradePasswordHash(ctx context.Context, id, hash string) error
	// SetTOTP stores the sealed secret with the step that confirmed it. A nil
	// secret switches one-time codes off and drops the recovery codes.
	SetTOTP(ctx context.Context, id string, secret Sealed, step int64) error
	// AcceptTOTPStep records step when it is above the last accepted one. It
	// returns false for a step that was used before.
	AcceptTOTPStep(ctx context.Context, id string, step int64) (bool, error)
	SetRecoveryCodes(ctx context.Context, id string, hashes []string) error
	// UseRecoveryCode removes the hash. It returns false when it is not there.
	UseRecoveryCode(ctx context.Context, id, hash string) (bool, error)
	SetLastLogin(ctx context.Context, id string, at time.Time) error
	// DeleteUser removes the account with its sessions and tokens.
	DeleteUser(ctx context.Context, id string) error
}
