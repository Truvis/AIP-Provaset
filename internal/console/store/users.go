package store

import (
	"context"
	"encoding/json"
	"slices"
	"time"

	"provaset/internal/console/core"
)

const userColumns = `id, name, display_name, roles, disabled, must_change, totp_secret_sealed IS NOT NULL,
	json_array_length(recovery_json), created_at, password_changed_at, last_login_at`

func userDest(u *core.User) []any {
	return []any{&u.ID, &u.Name, &u.DisplayName, roles{&u.Roles}, &u.Disabled, &u.MustChangePassword, &u.TOTPEnabled,
		&u.RecoveryCodesLeft, at{&u.CreatedAt}, at{&u.PasswordChangedAt}, at{&u.LastLoginAt}}
}

func scanUser(row scanner) (core.User, error) {
	var u core.User
	return u, row.Scan(userDest(&u)...)
}

func (t *tx) User(ctx context.Context, id string) (core.User, error) {
	u, err := scanUser(t.db.QueryRowContext(ctx, "SELECT "+userColumns+" FROM users WHERE id = ?", id))
	return u, missing(err, "user")
}

func (t *tx) UserAuth(ctx context.Context, id string) (core.UserAuth, error) {
	return t.userAuth(ctx, "id", id)
}

func (t *tx) UserAuthByName(ctx context.Context, name string) (core.UserAuth, error) {
	return t.userAuth(ctx, "name_key", core.UserNameKey(name))
}

func (t *tx) userAuth(ctx context.Context, column, value string) (core.UserAuth, error) {
	var u core.UserAuth
	row := t.db.QueryRowContext(ctx, "SELECT "+userColumns+", password_hash, totp_secret_sealed, totp_last_step, recovery_json FROM users WHERE "+column+" = ?", value)
	err := row.Scan(append(userDest(&u.User), &u.PasswordHash, (*[]byte)(&u.TOTPSecret), &u.TOTPLastStep, fromJSON{&u.RecoveryHashes})...)
	return u, missing(err, "user")
}

func (t *tx) Users(ctx context.Context, page core.Page) (core.List[core.User], error) {
	return paged[core.User]{
		columns: userColumns, from: "users", name: "name", keys: []string{"name_key"}, scan: scanUser,
	}.page(ctx, t, page)
}

func (t *tx) CountUsers(ctx context.Context) (n int, err error) {
	err = t.db.QueryRowContext(ctx, "SELECT count(*) FROM users").Scan(&n)
	return n, err
}

func (t *tx) CountEnabledAdmins(ctx context.Context) (n int, err error) {
	// The names of the roles are fixed and none is part of another.
	err = t.db.QueryRowContext(ctx, "SELECT count(*) FROM users WHERE disabled = 0 AND must_change = 0 AND instr(roles, ?) > 0", string(core.RoleAdmin)).Scan(&n)
	return n, err
}

func (t *tx) InsertUser(ctx context.Context, u core.UserAuth) error {
	if u.RecoveryHashes == nil {
		u.RecoveryHashes = []string{}
	}
	_, err := t.exec(ctx, `INSERT INTO users (id, name, name_key, display_name, password_hash, roles, disabled, must_change,
			totp_secret_sealed, totp_last_step, recovery_json, created_at, password_changed_at, last_login_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		u.ID, u.Name, core.UserNameKey(u.Name), u.DisplayName, u.PasswordHash, joinRoles(u.Roles), u.Disabled, u.MustChangePassword,
		sealed(u.TOTPSecret), u.TOTPLastStep, asJSON{u.RecoveryHashes}, ms(u.CreatedAt), ms(u.PasswordChangedAt), ms(u.LastLoginAt))
	return taken(err, "name", "There is a user named %s already.", u.Name)
}

func (t *tx) UpdateUser(ctx context.Context, u core.User) error {
	return t.change(ctx, "user", "UPDATE users SET display_name = ?, roles = ?, disabled = ?, must_change = ? WHERE id = ?",
		u.DisplayName, joinRoles(u.Roles), u.Disabled, u.MustChangePassword, u.ID)
}

func (t *tx) SetPassword(ctx context.Context, id, hash string, mustChange bool, when time.Time) error {
	return t.change(ctx, "user", "UPDATE users SET password_hash = ?, must_change = ?, password_changed_at = ? WHERE id = ?",
		hash, mustChange, ms(when), id)
}

func (t *tx) UpgradePasswordHash(ctx context.Context, id, hash string) error {
	return t.change(ctx, "user", "UPDATE users SET password_hash = ? WHERE id = ?", hash, id)
}

func (t *tx) SetTOTP(ctx context.Context, id string, secret core.Sealed, step int64) error {
	if len(secret) == 0 {
		return t.change(ctx, "user", "UPDATE users SET totp_secret_sealed = NULL, totp_last_step = 0, recovery_json = '[]' WHERE id = ?", id)
	}
	return t.change(ctx, "user", "UPDATE users SET totp_secret_sealed = ?, totp_last_step = ? WHERE id = ?", sealed(secret), step, id)
}

func (t *tx) AcceptTOTPStep(ctx context.Context, id string, step int64) (bool, error) {
	n, err := t.exec(ctx, "UPDATE users SET totp_last_step = ? WHERE id = ? AND totp_last_step < ?", step, id, step)
	return n == 1, err
}

func (t *tx) SetRecoveryCodes(ctx context.Context, id string, hashes []string) error {
	if hashes == nil {
		hashes = []string{}
	}
	return t.change(ctx, "user", "UPDATE users SET recovery_json = ? WHERE id = ?", asJSON{hashes}, id)
}

func (t *tx) UseRecoveryCode(ctx context.Context, id, hash string) (bool, error) {
	var stored string
	if err := t.db.QueryRowContext(ctx, "SELECT recovery_json FROM users WHERE id = ?", id).Scan(&stored); err != nil {
		return false, missing(err, "user")
	}
	var hashes []string
	if err := json.Unmarshal([]byte(stored), &hashes); err != nil {
		return false, err
	}
	i := slices.Index(hashes, hash)
	if i < 0 {
		return false, nil
	}
	return true, t.SetRecoveryCodes(ctx, id, slices.Delete(hashes, i, i+1))
}

func (t *tx) SetLastLogin(ctx context.Context, id string, when time.Time) error {
	return t.change(ctx, "user", "UPDATE users SET last_login_at = ? WHERE id = ?", ms(when), id)
}

func (t *tx) DeleteUser(ctx context.Context, id string) error {
	// Filters that others use stay. Nobody owns them then.
	if _, err := t.exec(ctx, "UPDATE saved_filters SET user_id = NULL WHERE user_id = ? AND shared = 1", id); err != nil {
		return err
	}
	return t.change(ctx, "user", "DELETE FROM users WHERE id = ?", id)
}

const sessionColumns = "hash, user_id, created_at, last_seen_at, expires_at, proof_at, code_pending, user_agent, address"

func scanSession(row scanner) (core.Session, error) {
	var s core.Session
	return s, row.Scan(digest{&s.Hash}, &s.UserID, at{&s.CreatedAt}, at{&s.LastSeenAt}, at{&s.ExpiresAt}, at{&s.ProofAt},
		&s.CodePending, &s.UserAgent, &s.Address)
}

func (t *tx) Session(ctx context.Context, hash [32]byte) (core.Session, error) {
	s, err := scanSession(t.db.QueryRowContext(ctx, "SELECT "+sessionColumns+" FROM sessions WHERE hash = ?", hash[:]))
	return s, missing(err, "session")
}

func (t *tx) SessionsOfUser(ctx context.Context, userID string) ([]core.Session, error) {
	return all(ctx, t, scanSession, "SELECT "+sessionColumns+" FROM sessions WHERE user_id = ? ORDER BY last_seen_at DESC, hash", userID)
}

func (t *tx) InsertSession(ctx context.Context, s core.Session) error {
	_, err := t.exec(ctx, "INSERT INTO sessions ("+sessionColumns+") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
		s.Hash[:], s.UserID, ms(s.CreatedAt), ms(s.LastSeenAt), ms(s.ExpiresAt), ms(s.ProofAt), s.CodePending, s.UserAgent, s.Address)
	return err
}

func (t *tx) TouchSession(ctx context.Context, hash [32]byte, when time.Time) error {
	return t.change(ctx, "session", "UPDATE sessions SET last_seen_at = max(last_seen_at, ?) WHERE hash = ?", ms(when), hash[:])
}

func (t *tx) SetSessionProof(ctx context.Context, hash [32]byte, when time.Time) error {
	return t.change(ctx, "session", "UPDATE sessions SET proof_at = ? WHERE hash = ?", ms(when), hash[:])
}

func (t *tx) DeleteSession(ctx context.Context, hash [32]byte) error {
	_, err := t.exec(ctx, "DELETE FROM sessions WHERE hash = ?", hash[:])
	return err
}

func (t *tx) DeleteSessionsOfUser(ctx context.Context, userID string) (int, error) {
	return t.exec(ctx, "DELETE FROM sessions WHERE user_id = ?", userID)
}

func (t *tx) DeleteOldSessions(ctx context.Context, now, idleSince time.Time) (int, error) {
	return t.exec(ctx, "DELETE FROM sessions WHERE expires_at <= ? OR last_seen_at <= ?", ms(now), ms(idleSince))
}

const tokenFrom = "api_tokens t JOIN users u ON u.id = t.user_id"
const tokenColumns = "t.id, t.name, t.prefix, t.roles, t.user_id, u.name, t.created_at, t.expires_at, t.last_used_at, t.last_used_from, t.revoked_at"

func scanToken(row scanner) (core.APIToken, error) {
	var k core.APIToken
	return k, row.Scan(&k.ID, &k.Name, &k.Prefix, roles{&k.Roles}, &k.UserID, &k.UserName, at{&k.CreatedAt}, at{&k.ExpiresAt},
		at{&k.LastUsedAt}, &k.LastUsedFrom, at{&k.RevokedAt})
}

func (t *tx) APIToken(ctx context.Context, id string) (core.APIToken, error) {
	k, err := scanToken(t.db.QueryRowContext(ctx, "SELECT "+tokenColumns+" FROM "+tokenFrom+" WHERE t.id = ?", id))
	return k, missing(err, "token")
}

func (t *tx) APITokenByHash(ctx context.Context, hash [32]byte) (core.APIToken, error) {
	k, err := scanToken(t.db.QueryRowContext(ctx, "SELECT "+tokenColumns+" FROM "+tokenFrom+" WHERE t.hash = ?", hash[:]))
	return k, missing(err, "token")
}

func (t *tx) APITokens(ctx context.Context, page core.Page) (core.List[core.APIToken], error) {
	return paged[core.APIToken]{
		columns: tokenColumns, from: tokenFrom, name: "created", keys: []string{"t.created_at", "t.id"}, desc: true, scan: scanToken,
	}.page(ctx, t, page)
}

func (t *tx) InsertAPIToken(ctx context.Context, k core.APIToken, hash [32]byte) error {
	_, err := t.exec(ctx, `INSERT INTO api_tokens (id, name, hash, prefix, roles, user_id, created_at, expires_at, last_used_at, last_used_from, revoked_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		k.ID, k.Name, hash[:], k.Prefix, joinRoles(k.Roles), k.UserID, ms(k.CreatedAt), ms(k.ExpiresAt), ms(k.LastUsedAt), k.LastUsedFrom, ms(k.RevokedAt))
	return err
}

func (t *tx) TouchAPIToken(ctx context.Context, id string, when time.Time, from string) error {
	return t.change(ctx, "token", "UPDATE api_tokens SET last_used_at = max(last_used_at, ?), last_used_from = ? WHERE id = ?", ms(when), from, id)
}

func (t *tx) RevokeAPIToken(ctx context.Context, id string, when time.Time) error {
	// The first revocation counts.
	return t.change(ctx, "token", "UPDATE api_tokens SET revoked_at = CASE revoked_at WHEN 0 THEN ? ELSE revoked_at END WHERE id = ?", ms(when), id)
}
