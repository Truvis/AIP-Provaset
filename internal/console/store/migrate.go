package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"slices"
	"strconv"
	"time"

	"provaset/internal/brand"
)

// The migrations are numbered from 1. A number is missing only when it was given out
// for work that is not here yet (givenOut). A released migration is never edited: its
// digest is stored with the database, and a database that was made with other bytes is
// refused.
//
//go:embed migrations/*.sql
var migrationFiles embed.FS

// givenOut are the numbers that may be missing: 2 to 6 belong to the logs, the reports,
// the attacks and the services of the console, and 7 to 9 are left between them and the
// devices. 12 belongs to the answers about a flaw. A file with one of them needs no change here.
var givenOut = map[int]bool{2: true, 3: true, 4: true, 5: true, 6: true, 7: true, 8: true, 9: true, 12: true}

// applicationID marks the file as a database of this program (SQLite header
// field "application_id"). It says "PVST".
const applicationID = 0x50565354

var (
	// ErrNewer: a newer version of the program has changed the schema.
	ErrNewer = errors.New("the database was written by a newer version")
	// ErrForeign: the file is a database of another program, or no database.
	ErrForeign = errors.New("the file is not a database of this program")
	// ErrChanged: a migration that was applied is not the one this program
	// knows.
	ErrChanged = errors.New("the database was made by a different build")
)

type migration struct {
	version int
	name    string
	sql     string
	sha256  string
}

var migrationName = regexp.MustCompile(`^([0-9]{4})_([a-z0-9_]+)\.sql$`)

// migrations reads the embedded files and checks their numbers.
func migrations(files fs.FS) ([]migration, error) {
	entries, err := fs.ReadDir(files, "migrations") // sorted by name
	if err != nil {
		return nil, err
	}
	var out []migration
	for _, e := range entries {
		m := migrationName.FindStringSubmatch(e.Name())
		if m == nil {
			return nil, fmt.Errorf("migration %s: the name must be NNNN_name.sql", e.Name())
		}
		data, err := fs.ReadFile(files, "migrations/"+e.Name())
		if err != nil {
			return nil, err
		}
		version, _ := strconv.Atoi(m[1])
		next := 1
		if len(out) > 0 {
			next = out[len(out)-1].version + 1
		}
		for next < version && givenOut[next] {
			next++
		}
		if version != next {
			return nil, fmt.Errorf("migration %s: want number %04d. Two migrations must not share a number, and none may be missing", e.Name(), next)
		}
		sum := sha256.Sum256(data)
		out = append(out, migration{version, m[2], string(data), hex.EncodeToString(sum[:])})
	}
	if len(out) == 0 {
		return nil, errors.New("no migrations")
	}
	return out, nil
}

// prepare checks that the file is ours and applies what is missing.
func (s *Store) prepare(ctx context.Context) error {
	known, err := migrations(migrationFiles)
	if err != nil {
		return fmt.Errorf("store: %w", err)
	}
	if err := checkOwner(ctx, s.write, true); err != nil {
		return fmt.Errorf("store: %s: %w", s.path, err)
	}
	// The mode is stored in the file. Two processes that open a new file at
	// the same moment can meet here, and SQLite then does not wait.
	for attempt := 0; ; attempt++ {
		var mode string
		err := s.write.QueryRowContext(ctx, "PRAGMA journal_mode = WAL").Scan(&mode)
		if err == nil && mode == "wal" {
			break
		}
		if err == nil {
			return fmt.Errorf("store: %s: this file system does not support a write-ahead log (mode %s). Use a local disk", s.path, mode)
		}
		if attempt == 50 || !busy(err) {
			return fmt.Errorf("store: %s: %w", s.path, err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
	if err := s.migrate(ctx, known); err != nil {
		return fmt.Errorf("store: %s: %w", s.path, err)
	}
	return nil
}

// checkOwner refuses a file that something else has written. It changes
// nothing. An empty database is fine only when empty is true: it is new.
func checkOwner(ctx context.Context, db *sql.DB, empty bool) error {
	var id int64
	var tables int
	for query, dest := range map[string]any{"PRAGMA application_id": &id, "SELECT count(*) FROM sqlite_schema": &tables} {
		if err := db.QueryRowContext(ctx, query).Scan(dest); hasCode(err, sqliteNotADB) {
			return ErrForeign
		} else if err != nil {
			return err
		}
	}
	if id == applicationID || empty && id == 0 && tables == 0 {
		return nil
	}
	return ErrForeign
}

// migrate applies all missing migrations in one transaction, so that a
// failure leaves the database as it was and the old program can still use it.
func (s *Store) migrate(ctx context.Context, known []migration) error {
	t, err := s.write.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer t.Rollback()
	if _, err := t.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version    INTEGER PRIMARY KEY,
		name       TEXT NOT NULL,
		sha256     TEXT NOT NULL,
		applied_at INTEGER NOT NULL
	) STRICT`); err != nil {
		return err
	}
	applied, err := appliedMigrations(ctx, t)
	if err != nil {
		return err
	}
	newest := known[len(known)-1].version
	missing := slices.Clone(known)
	for _, a := range applied {
		if a.version > newest {
			return fmt.Errorf("%w. It has schema %d (%s) and %s knows up to %d. Start the newer version, or restore a backup from before the upgrade",
				ErrNewer, a.version, a.name, brand.Full(), newest)
		}
		i := slices.IndexFunc(missing, func(m migration) bool { return m.version == a.version })
		if i < 0 || missing[i].sha256 != a.sha256 {
			return fmt.Errorf("%w. Schema %d (%s) has other contents there than here. This happens between development builds. Use the build that made it, or start with a new database",
				ErrChanged, a.version, a.name)
		}
		missing = slices.Delete(missing, i, i+1)
	}
	for _, a := range applied {
		// One that came later can be there while one before it is missing: the schema of a
		// file is the one up to which nothing is missing.
		if len(missing) == 0 || a.version < missing[0].version {
			s.was = a.version
		}
	}
	if len(missing) == 0 {
		return nil
	}
	for _, m := range missing {
		if _, err := t.ExecContext(ctx, m.sql); err != nil {
			return fmt.Errorf("schema %d (%s): %w", m.version, m.name, err)
		}
		if _, err := t.ExecContext(ctx, "INSERT INTO schema_migrations (version, name, sha256, applied_at) VALUES (?, ?, ?, ?)",
			m.version, m.name, m.sha256, s.now().UnixMilli()); err != nil {
			return err
		}
	}
	if _, err := t.ExecContext(ctx, "PRAGMA application_id = "+strconv.Itoa(applicationID)); err != nil {
		return err
	}
	return t.Commit()
}

func appliedMigrations(ctx context.Context, t *sql.Tx) ([]migration, error) {
	rows, err := t.QueryContext(ctx, "SELECT version, name, sha256 FROM schema_migrations ORDER BY version")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []migration
	for rows.Next() {
		var m migration
		if err := rows.Scan(&m.version, &m.name, &m.sha256); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// Brought says from which schema Open has brought the file to the one of this
// program. ok is false for a new file, and for one that had it already.
func (s *Store) Brought() (from, to int, ok bool) {
	to = SchemaVersion()
	return s.was, to, s.was > 0 && s.was < to
}

// SchemaVersion is the newest schema this program knows.
func SchemaVersion() int {
	known, err := migrations(migrationFiles)
	if err != nil {
		return 0
	}
	return known[len(known)-1].version
}
