// Package store keeps the data of the console in one SQLite file. It is the
// only package that writes SQL. It implements core.Store.
//
// How it is set up:
//
//   - Write-ahead log, so that readers never wait for the writer and see one
//     snapshot per View.
//   - One connection writes. Update takes the write lock when it begins, so
//     two updates run one after the other and never fail halfway because of
//     each other. A second process, for example "console backup", waits for
//     the lock up to the busy timeout.
//   - Every commit reaches the disk before Update returns (synchronous=FULL).
//     A crash or a power cut loses the transaction in progress and nothing
//     that was reported as done.
//   - Foreign keys are on, tables are STRICT, and the connections of View are
//     query_only.
//
// A time is stored in milliseconds. A caller that compares a time it read
// with one it wrote must expect it to be cut to a millisecond.
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	_ "github.com/glebarez/go-sqlite" // the driver "sqlite"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

const (
	// readers is the number of read connections. More than there are cores, so
	// that a report or an export does not hold up the short pages, and not many
	// more, because the scan that writes shares the cores with them.
	readers = 8
	// busyTimeout is how long a statement waits for another process.
	busyTimeout = 10 * time.Second
)

// Options configures Open.
type Options struct {
	// Now is the clock that decides whether an accepted risk is in force. Nil
	// means time.Now.
	Now func() time.Time
	// Compare compares two package versions, for the version that ends all
	// findings of a group. Nil means that groups with several versions list
	// them all. The console passes vercmp.OfUpdates.
	Compare model.CompareFunc
}

// Store is an open database. It is safe for concurrent use.
type Store struct {
	path    string
	was     int // the schema that Open has found
	now     func() time.Time
	compare model.CompareFunc
	read    *sql.DB
	write   *sql.DB
	writes  atomic.Uint64
	groups  keptAnswers
	// full is true since a change found no room on the disk, until the next one that
	// is stored.
	full atomic.Bool
}

// Writes counts the transactions that changed something. Who keeps the answer
// of a query can tell from it that the answer is still good.
func (s *Store) Writes() uint64 { return s.writes.Load() }

var _ core.Store = (*Store)(nil)

// Open opens the database file and brings its schema up to date. A missing
// file is created, readable by its owner only. The directory must exist.
//
// It refuses a file that is no Provaset database (ErrForeign) and one that a
// newer version of the program has written (ErrNewer), and changes neither.
func Open(ctx context.Context, path string, opts Options) (*Store, error) {
	if opts.Now == nil {
		opts.Now = time.Now
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	// SQLite would create the file with the mode the umask leaves. The log
	// files next to it get the mode of the database.
	f, err := os.OpenFile(abs, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	if err := f.Close(); err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	s := &Store{path: abs, now: opts.Now, compare: opts.Compare}
	if s.write, err = sql.Open("sqlite", dsn(abs, "immediate", "synchronous(FULL)")); err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	s.write.SetMaxOpenConns(1)
	s.write.SetConnMaxIdleTime(0)
	if err := s.prepare(ctx); err != nil {
		s.write.Close()
		return nil, err
	}
	if s.read, err = sql.Open("sqlite", dsn(abs, "deferred", "query_only(1)")); err != nil {
		s.write.Close()
		return nil, fmt.Errorf("store: %w", err)
	}
	s.read.SetMaxOpenConns(readers)
	s.read.SetMaxIdleConns(readers)
	return s, nil
}

// dsn names the file and the settings of each connection. The path is
// escaped, so no character in it can add a setting.
func dsn(path, lock string, pragmas ...string) string {
	q := url.Values{"_txlock": {lock}}
	for _, p := range append([]string{
		fmt.Sprintf("busy_timeout(%d)", busyTimeout.Milliseconds()),
		"foreign_keys(1)",
		"trusted_schema(0)",
		"temp_store(MEMORY)", // the image has no writable temporary directory by default
		"cache_size(-16000)", // 16 MB for each connection
	}, pragmas...) {
		q.Add("_pragma", p)
	}
	return "file:" + (&url.URL{Path: path}).EscapedPath() + "?" + q.Encode()
}

// Close closes the database. Nothing else may be running.
func (s *Store) Close() error {
	return errors.Join(s.read.Close(), s.write.Close())
}

// Ping runs a trivial query, for the health check. When the disk was full at the last
// change, it tries a small one: a console that can only be read is not healthy.
func (s *Store) Ping(ctx context.Context) error {
	var n int
	if err := s.read.QueryRowContext(ctx, "SELECT count(*) FROM schema_migrations").Scan(&n); err != nil || !s.full.Load() {
		return err
	}
	return s.Update(ctx, func(tx core.Tx) error {
		return tx.SetSetting(ctx, core.Setting{Key: "store.room", Value: []byte("true"), UpdatedAt: s.now(), UpdatedBy: core.System("console").Actor()})
	})
}

// tx implements core.Tx on one transaction. View hands it out as a
// core.Reader on a connection that cannot write.
type tx struct {
	db      *sql.Tx
	now     time.Time
	compare model.CompareFunc
	// numbers remembers seq of machines and scans by id.
	numbers map[string]int64
	// snapshots has the numbers of the snapshots that were written.
	snapshots map[core.FindingSnapshot]int64
	// lapsed remembers whether an exception has run out that no event has
	// ended yet: 1 yes, -1 no, 0 not asked.
	lapsed int
	// kept has the answers about groups, and writes says how much was written
	// before this transaction began. nil in one that writes.
	kept   *keptAnswers
	writes uint64
}

var _ core.Tx = (*tx)(nil)

// View runs f on one snapshot of the database.
func (s *Store) View(ctx context.Context, f func(core.Reader) error) error {
	writes := s.writes.Load() // before the snapshot: an answer is never older than it says
	t, err := s.read.BeginTx(ctx, nil)
	if err != nil {
		return translate(err)
	}
	defer t.Rollback()
	return translate(f(&tx{db: t, now: s.now(), compare: s.compare, kept: &s.groups, writes: writes}))
}

// Update runs f in a write transaction and commits when it returns nil.
func (s *Store) Update(ctx context.Context, f func(core.Tx) error) error {
	t, err := s.write.BeginTx(ctx, nil)
	if err != nil {
		return translate(err)
	}
	defer t.Rollback() // does nothing after Commit, and runs after a panic
	if err := f(&tx{db: t, now: s.now(), compare: s.compare}); err != nil {
		if hasCode(err, sqliteFull) {
			s.full.Store(true)
		}
		return translate(err)
	}
	err = t.Commit()
	s.full.Store(hasCode(err, sqliteFull))
	s.writes.Add(1)
	return translate(err)
}

// Backup writes a consistent copy of the database file path to a new file,
// while the console may be running. The copy is readable by its owner only. An
// existing file is never replaced, and nothing is left behind after an error.
//
// It changes nothing in the database, not even its schema: a backup made with
// a newer program before an upgrade can still be used by the old one. The copy
// holds the encrypted secrets and not the master key. It has one setting more,
// core.BackupMark, from which a console sees that it was started with a backup.
func Backup(ctx context.Context, path, dest string) (err error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return fmt.Errorf("store: %w", err)
	}
	if fi, err := os.Stat(abs); err != nil {
		return fmt.Errorf("store: there is no database to back up: %w", err)
	} else if !fi.Mode().IsRegular() {
		return fmt.Errorf("store: %s is not a file", abs)
	}
	db, err := sql.Open("sqlite", dsn(abs, "deferred"))
	if err != nil {
		return fmt.Errorf("store: %w", err)
	}
	defer db.Close()
	if err := checkOwner(ctx, db, false); err != nil {
		return fmt.Errorf("store: %s: %w", abs, err)
	}
	f, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("store: %s exists already and is not replaced", dest)
	}
	if err != nil {
		return fmt.Errorf("store: %w", err)
	}
	defer func() {
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			os.Remove(dest)
		}
	}()
	// SQLite accepts an existing target when it is empty.
	if _, err := db.ExecContext(ctx, "VACUUM INTO ?", dest); err != nil {
		return fmt.Errorf("store: backup: %w", err)
	}
	if err := markBackup(ctx, dest); err != nil {
		return fmt.Errorf("store: backup: %w", err)
	}
	return f.Sync()
}

// markBackup writes into a copy when it was made.
func markBackup(ctx context.Context, dest string) error {
	abs, err := filepath.Abs(dest)
	if err != nil {
		return err
	}
	db, err := sql.Open("sqlite", dsn(abs, "immediate", "journal_mode(DELETE)", "synchronous(FULL)"))
	if err != nil {
		return err
	}
	now := time.Now()
	value, err := json.Marshal(now.UTC().Truncate(time.Second))
	if err == nil {
		_, err = db.ExecContext(ctx, `INSERT INTO settings (key, value_json, updated_at, updated_by) VALUES (?, ?, ?, ?)
			ON CONFLICT (key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at`, core.BackupMark, string(value), ms(now), actor(core.System("command line").Actor()))
	}
	return errors.Join(err, db.Close())
}
