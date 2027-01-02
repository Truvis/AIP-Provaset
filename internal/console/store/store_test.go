package store

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"provaset/internal/console/core"
)

// TestMain lets the test binary act as a second process.
func TestMain(m *testing.M) {
	switch os.Getenv("STORE_TEST_CHILD") {
	case "count":
		childCount(os.Getenv("STORE_TEST_DB"), os.Getenv("STORE_TEST_NAME"))
	case "crash":
		childCrash(os.Getenv("STORE_TEST_DB"))
	case "hold":
		childHold(os.Getenv("STORE_TEST_DB"))
	default:
		os.Exit(m.Run())
	}
}

func child(t *testing.T, mode, db string, env ...string) *exec.Cmd {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe)
	cmd.Env = append(os.Environ(), append(env, "STORE_TEST_CHILD="+mode, "STORE_TEST_DB="+db)...)
	cmd.Stderr = os.Stderr
	return cmd
}

func TestOpenMakesAPrivateFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "a b?_pragma=foreign_keys(0)#%41.db") // no part of a name is a setting
	s := openAt(t, path, &clock{now})
	addMachine(t, s, "web-01")
	for _, name := range []string{path, path + "-wal", path + "-shm"} {
		fi, err := os.Stat(name)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("%s has mode %o", filepath.Base(name), fi.Mode().Perm())
		}
	}
	for _, db := range []*sql.DB{s.read, s.write} {
		for pragma, want := range map[string]string{"foreign_keys": "1", "journal_mode": "wal", "busy_timeout": "10000", "trusted_schema": "0"} {
			var got string
			if err := db.QueryRow("PRAGMA " + pragma).Scan(&got); err != nil || got != want {
				t.Errorf("%s is %s (%v), want %s", pragma, got, err, want)
			}
		}
	}
	var sync string
	if err := s.write.QueryRow("PRAGMA synchronous").Scan(&sync); err != nil || sync != "2" {
		t.Errorf("synchronous is %s (%v), want 2 (FULL)", sync, err)
	}
	if err := s.Ping(ctx); err != nil {
		t.Error(err)
	}
	if _, err := Open(ctx, filepath.Join(dir, "missing", "x.db"), Options{}); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a missing directory gives %v", err)
	}
}

func TestReopenKeepsData(t *testing.T) {
	path := filepath.Join(t.TempDir(), "console.db")
	s := openAt(t, path, &clock{now})
	m := addMachine(t, s, "web-01", "prod")
	s.Close()
	s = openAt(t, path, &clock{now})
	got := get(t, s, func(r core.Reader) (core.Machine, error) { return r.Machine(ctx, m.ID) })
	same(t, "machine", got, m)
	var n int
	if err := s.read.QueryRow("SELECT max(version) FROM schema_migrations").Scan(&n); err != nil || n != SchemaVersion() {
		t.Errorf("the schema is %d (%v), want %d", n, err, SchemaVersion())
	}
}

func TestRefuseOtherDatabases(t *testing.T) {
	dir := t.TempDir()
	change := func(t *testing.T, name string, statements ...string) string {
		path := filepath.Join(dir, name)
		s, err := Open(ctx, path, Options{})
		if err != nil {
			t.Fatal(err)
		}
		for _, stmt := range statements {
			if _, err := s.write.Exec(stmt); err != nil {
				t.Fatal(err)
			}
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		return path
	}
	foreignDB := func(t *testing.T) string {
		path := filepath.Join(dir, "other.db")
		db, err := sql.Open("sqlite", path)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if _, err := db.Exec("CREATE TABLE users (x)"); err != nil {
			t.Fatal(err)
		}
		return path
	}
	for _, tc := range []struct {
		name string
		path func(t *testing.T) string
		want error
		text string
	}{
		{"newer", func(t *testing.T) string {
			return change(t, "newer.db", fmt.Sprintf("INSERT INTO schema_migrations VALUES (%d, 'future', 'x', 0)", SchemaVersion()+1))
		}, ErrNewer, "Start the newer version, or restore a backup"},
		{"other build", func(t *testing.T) string {
			return change(t, "changed.db", "UPDATE schema_migrations SET sha256 = 'x' WHERE version = 1")
		}, ErrChanged, "start with a new database"},
		{"another program", foreignDB, ErrForeign, "not a database of this program"},
		{"another application id", func(t *testing.T) string { return change(t, "id.db", "PRAGMA application_id = 7") }, ErrForeign, ""},
		{"no database", func(t *testing.T) string {
			path := filepath.Join(dir, "text.db")
			if err := os.WriteFile(path, bytes.Repeat([]byte("no database "), 100), 0o600); err != nil {
				t.Fatal(err)
			}
			return path
		}, ErrForeign, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := tc.path(t)
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			s, err := Open(ctx, path, Options{})
			if err == nil {
				s.Close()
			}
			if !errors.Is(err, tc.want) || !strings.Contains(err.Error(), tc.text) || !strings.Contains(err.Error(), path) {
				t.Fatalf("got %v, want %v with %q", err, tc.want, tc.text)
			}
			after, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(before, after) {
				t.Error("the refused file was changed")
			}
		})
	}
}

func TestMigrationNumbers(t *testing.T) {
	mk := func(names ...string) fs.FS {
		f := fstest.MapFS{}
		for _, n := range names {
			f["migrations/"+n] = &fstest.MapFile{Data: []byte("SELECT 1")}
		}
		return f
	}
	if got, err := migrations(mk("0001_a.sql", "0002_b.sql")); err != nil || len(got) != 2 || got[1].name != "b" {
		t.Errorf("got %v %v", got, err)
	}
	// 2 to 9 were given out for work that is not here yet, and 11 was not.
	if got, err := migrations(mk("0001_a.sql", "0003_b.sql", "0010_c.sql")); err != nil || len(got) != 3 || got[2].version != 10 {
		t.Errorf("got %v %v", got, err)
	}
	for _, bad := range []fs.FS{mk(), mk("0002_a.sql"), mk("0001_a.sql", "0001_b.sql"), mk("0001_a.sql", "0011_b.sql"), mk("0001_a.sql", "0010_b.sql", "0012_c.sql"), mk("1_a.sql"), mk("0001_a.txt")} {
		if got, err := migrations(bad); err == nil {
			t.Errorf("accepted %v", got)
		}
	}
}

// TestFailedMigrationLeavesNothing: a second migration that fails takes the
// first one back with it.
func TestFailedMigrationLeavesNothing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.db")
	db, err := sql.Open("sqlite", dsn(path, "immediate"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	s := &Store{path: path, now: time.Now, write: db}
	err = s.migrate(ctx, []migration{{1, "good", "CREATE TABLE a (x)", "1"}, {2, "bad", "CREATE TABLE b (x); CREATE TABLE a (x)", "2"}})
	if err == nil || !strings.Contains(err.Error(), "schema 2 (bad)") {
		t.Fatalf("got %v", err)
	}
	var n int
	if err := db.QueryRow("SELECT count(*) FROM sqlite_schema").Scan(&n); err != nil || n != 0 {
		t.Errorf("%d objects are left (%v)", n, err)
	}
	if err := s.migrate(ctx, []migration{{1, "good", "CREATE TABLE a (x)", "1"}}); err != nil {
		t.Error(err)
	}
	if err := s.migrate(ctx, []migration{{1, "good", "CREATE TABLE a (x)", "1"}, {2, "fixed", "CREATE TABLE b (x)", "2"}}); err != nil {
		t.Errorf("a second start with a new migration: %v", err)
	}
}

// TestMigrationsThatComeLater: two pieces of work have numbers of their own. A database
// that has the second one gets the first one too, and one with a schema that this program
// does not have is refused.
func TestMigrationsThatComeLater(t *testing.T) {
	db, err := sql.Open("sqlite", dsn(filepath.Join(t.TempDir(), "x.db"), "immediate"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	s := &Store{path: "x.db", now: time.Now, write: db}
	first, logs, devices := migration{1, "initial", "CREATE TABLE a (x)", "1"}, migration{2, "logs", "CREATE TABLE b (x)", "2"}, migration{10, "devices", "CREATE TABLE c (x)", "10"}
	for _, known := range [][]migration{{first}, {first, devices}, {first, logs, devices}, {first, logs, devices}} {
		if err := s.migrate(ctx, known); err != nil {
			t.Fatalf("%d migrations: %v", len(known), err)
		}
	}
	var n int
	if err := db.QueryRow("SELECT count(*) FROM schema_migrations").Scan(&n); err != nil || n != 3 {
		t.Errorf("%d are applied, %v", n, err)
	}
	if err := s.migrate(ctx, []migration{first, devices}); !errors.Is(err, ErrChanged) || !strings.Contains(err.Error(), "Schema 2 (logs)") {
		t.Errorf("a program without one of them: %v", err)
	}
	if err := s.migrate(ctx, []migration{first, logs}); !errors.Is(err, ErrNewer) {
		t.Errorf("an older program: %v", err)
	}
}

func TestUpdateRollsBack(t *testing.T) {
	s, _ := newStore(t)
	insert := func(tx core.Tx) {
		if err := tx.SetSetting(ctx, core.Setting{Key: "x", Value: []byte("1"), UpdatedAt: now}); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Setting(ctx, "x"); err != nil {
			t.Errorf("a transaction does not see its own change: %v", err)
		}
	}
	absent := func(what string) {
		t.Helper()
		_, err := func() (x core.Setting, err error) {
			err = s.View(ctx, func(r core.Reader) error { x, err = r.Setting(ctx, "x"); return err })
			return x, err
		}()
		if !errors.Is(err, core.ErrNotFound) {
			t.Errorf("%s: the change is there (%v)", what, err)
		}
	}
	mine := errors.New("mine")
	if err := s.Update(ctx, func(tx core.Tx) error { insert(tx); return mine }); !errors.Is(err, mine) {
		t.Errorf("got %v", err)
	}
	absent("after an error")

	func() {
		defer func() {
			if recover() == nil {
				t.Error("the panic was swallowed")
			}
		}()
		s.Update(ctx, func(tx core.Tx) error { insert(tx); panic("x") })
	}()
	absent("after a panic")

	cctx, cancel := context.WithCancel(ctx)
	if err := s.Update(cctx, func(tx core.Tx) error { insert(tx); cancel(); return nil }); err == nil {
		t.Error("an update that was cancelled reports success")
	}
	absent("after a cancelled context")

	update(t, s, func(tx core.Tx) error { insert(tx); return nil })
	get(t, s, func(r core.Reader) (core.Setting, error) { return r.Setting(ctx, "x") })
}

// TestViewCannotWrite: a Reader is a Tx underneath, and the connection still
// refuses a change.
func TestViewCannotWrite(t *testing.T) {
	s, _ := newStore(t)
	err := s.View(ctx, func(r core.Reader) error {
		return r.(core.Tx).SetSetting(ctx, core.Setting{Key: "x", Value: []byte("1")})
	})
	if err == nil || !strings.Contains(err.Error(), "readonly") {
		t.Errorf("got %v", err)
	}
}

// TestViewIsASnapshot: a reader sees the state of its first query, whatever is
// committed meanwhile, and does not hold the writer up.
func TestViewIsASnapshot(t *testing.T) {
	s, _ := newStore(t)
	view(t, s, func(r core.Reader) error {
		first, err := r.CountUsers(ctx)
		if err != nil {
			return err
		}
		done := make(chan error)
		go func() { done <- s.Update(ctx, func(tx core.Tx) error { return tx.InsertUser(ctx, user("anna")) }) }()
		select {
		case err := <-done:
			if err != nil {
				return err
			}
		case <-time.After(5 * time.Second):
			t.Fatal("the writer waits for a reader")
		}
		second, err := r.CountUsers(ctx)
		if first != 0 || second != 0 {
			t.Errorf("the snapshot moved: %d then %d", first, second)
		}
		return err
	})
	if n := get(t, s, func(r core.Reader) (int, error) { return r.CountUsers(ctx) }); n != 1 {
		t.Errorf("%d users after the update", n)
	}
}

// bump adds one to a counter that is read and written in one transaction.
func bump(s *Store, key string) error {
	return s.Update(ctx, func(tx core.Tx) error {
		n := 0
		switch v, err := tx.Setting(ctx, key); {
		case err == nil:
			fmt.Sscan(string(v.Value), &n)
		case !errors.Is(err, core.ErrNotFound):
			return err
		}
		return tx.SetSetting(ctx, core.Setting{Key: key, Value: fmt.Append(nil, n+1), UpdatedAt: now})
	})
}

func TestOneWriterInOneProcess(t *testing.T) {
	s, _ := newStore(t)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 25 {
				if err := bump(s, "n"); err != nil {
					t.Error(err)
				}
			}
		})
	}
	wg.Wait()
	if v := get(t, s, func(r core.Reader) (core.Setting, error) { return r.Setting(ctx, "n") }); string(v.Value) != "200" {
		t.Errorf("counted %s, want 200", v.Value)
	}
}

const childRounds = 60

func childCount(path, _ string) {
	s, err := Open(ctx, path, Options{})
	for i := 0; err == nil && i < childRounds; i++ {
		err = bump(s, "n")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "child:", err)
		os.Exit(1)
	}
	s.Close()
}

// TestTwoProcesses: two processes open a new file at the same time, and then
// both write. No update is lost and none fails.
func TestTwoProcesses(t *testing.T) {
	path := filepath.Join(t.TempDir(), "console.db")
	const children = 3
	var cmds []*exec.Cmd
	for range children {
		cmd := child(t, "count", path)
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		cmds = append(cmds, cmd)
	}
	s := openAt(t, path, &clock{now})
	for range childRounds {
		if err := bump(s, "n"); err != nil {
			t.Fatal(err)
		}
	}
	for _, cmd := range cmds {
		if err := cmd.Wait(); err != nil {
			t.Fatalf("a second process failed: %v", err)
		}
	}
	want := fmt.Sprint((children + 1) * childRounds)
	if v := get(t, s, func(r core.Reader) (core.Setting, error) { return r.Setting(ctx, "n") }); string(v.Value) != want {
		t.Errorf("counted %s, want %s", v.Value, want)
	}
}

// childCrash commits one update, and is killed in the middle of the second.
func childCrash(path string) {
	s, err := Open(ctx, path, Options{})
	if err != nil {
		panic(err)
	}
	m := func(name string) core.Machine {
		return core.Machine{ID: core.NewID(), Name: name, Kind: core.AccessSSH, Target: "ssh://u@" + name + ":22", Enabled: true, CreatedBy: anna, CreatedAt: now}
	}
	if err := s.Update(ctx, func(tx core.Tx) error { return tx.InsertMachine(ctx, m("committed")) }); err != nil {
		panic(err)
	}
	s.Update(ctx, func(tx core.Tx) error {
		for i := range 800 { // more than one page, so that a part may reach the disk
			if err := tx.InsertMachine(ctx, m(fmt.Sprint("half-", i))); err != nil {
				panic(err)
			}
		}
		fmt.Println("ready")
		select {} // the parent kills the process here
	})
}

// TestCrashBetweenWrites kills a process between two writes of one
// transaction. What was committed is there, nothing of the rest is, and the
// file is sound.
func TestCrashBetweenWrites(t *testing.T) {
	path := filepath.Join(t.TempDir(), "console.db")
	cmd := child(t, "crash", path)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	if line, err := bufio.NewReader(out).ReadString('\n'); err != nil || line != "ready\n" {
		t.Fatalf("child said %q, %v", line, err)
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	cmd.Wait()

	s := openAt(t, path, &clock{now})
	got := get(t, s, func(r core.Reader) (core.List[core.Machine], error) {
		return r.Machines(ctx, core.MachineFilter{}, "", core.Ascending, core.Page{})
	})
	if len(got.Items) != 1 || got.Items[0].Name != "committed" {
		t.Errorf("after the crash there are %d machines", len(got.Items))
	}
	var check string
	if err := s.read.QueryRow("PRAGMA integrity_check").Scan(&check); err != nil || check != "ok" {
		t.Errorf("integrity check: %s %v", check, err)
	}
	addMachine(t, s, "afterwards") // the lock of the dead process is gone
}

// childHold keeps the write lock until its input ends.
func childHold(path string) {
	s, err := Open(ctx, path, Options{})
	if err != nil {
		panic(err)
	}
	s.Update(ctx, func(core.Tx) error {
		fmt.Println("ready")
		bufio.NewReader(os.Stdin).ReadString('\n')
		return nil
	})
	s.Close()
}

// TestWaitForOtherProcess: an update waits for another process, a view does
// not, and an update that is given up says so.
func TestWaitForOtherProcess(t *testing.T) {
	path := filepath.Join(t.TempDir(), "console.db")
	s := openAt(t, path, &clock{now})
	cmd := child(t, "hold", path)
	in, _ := cmd.StdinPipe()
	out, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Wait()
	if _, err := bufio.NewReader(out).ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	if n := get(t, s, func(r core.Reader) (int, error) { return r.CountUsers(ctx) }); n != 0 {
		t.Errorf("%d users", n)
	}
	done := make(chan error, 1)
	go func() { done <- s.Update(ctx, func(tx core.Tx) error { return tx.InsertUser(ctx, user("anna")) }) }()
	select {
	case err := <-done:
		t.Fatalf("the update did not wait for the other process: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	in.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the update still waits")
	}
}

func TestBackup(t *testing.T) {
	s, _ := newStore(t)
	m := addMachine(t, s, "web-01")
	dir := t.TempDir()
	dest := filepath.Join(dir, "copy of it.db")

	// A backup runs while somebody else writes.
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			select {
			case <-stop:
				return
			default:
				if err := bump(s, "n"); err != nil {
					t.Error(err)
					return
				}
			}
		}
	})
	err := Backup(ctx, s.path, dest)
	close(stop)
	wg.Wait()
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(dest)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("backup: %v %v", fi, err)
	}
	copied := openAt(t, dest, &clock{now})
	same(t, "machine in the backup", get(t, copied, func(r core.Reader) (core.Machine, error) { return r.Machine(ctx, m.ID) }), m)

	if err := Backup(ctx, s.path, dest); err == nil || !strings.Contains(err.Error(), "exists already") {
		t.Errorf("a second backup to the same file: %v", err)
	}
	if _, err := os.Stat(dest); err != nil {
		t.Errorf("the refused backup removed the first one: %v", err)
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if err := Backup(cctx, s.path, filepath.Join(dir, "cancelled.db")); err == nil {
		t.Error("a cancelled backup reports success")
	}
	if _, err := os.Stat(filepath.Join(dir, "cancelled.db")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a failed backup leaves a file: %v", err)
	}

	// A backup of a file that is not there or not ours makes nothing.
	other := filepath.Join(dir, "text.db")
	if err := os.WriteFile(other, bytes.Repeat([]byte("no database "), 100), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{filepath.Join(dir, "none.db"), other, dir} {
		if err := Backup(ctx, path, filepath.Join(dir, "out.db")); err == nil {
			t.Errorf("a backup of %s succeeds", filepath.Base(path))
		}
		for _, name := range []string{"none.db", "out.db"} {
			if _, err := os.Stat(filepath.Join(dir, name)); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("a backup of %s left %s behind", filepath.Base(path), name)
			}
		}
	}
	// A database of a newer version can be backed up. That needs no knowledge
	// of its schema.
	if _, err := s.write.Exec("INSERT INTO schema_migrations VALUES (?, 'future', 'x', 0)", SchemaVersion()+1); err != nil {
		t.Fatal(err)
	}
	if err := Backup(ctx, s.path, filepath.Join(dir, "newer.db")); err != nil {
		t.Errorf("backup of a newer database: %v", err)
	}
}

func TestErrorsHaveCodes(t *testing.T) {
	s, _ := newStore(t)
	m := addMachine(t, s, "web-01")
	wantCode(t, s.View(ctx, func(r core.Reader) error { _, err := r.Machine(ctx, "none"); return err }), core.CodeNotFound)
	twin := m
	twin.ID = core.NewID()
	err := s.Update(ctx, func(tx core.Tx) error { return tx.InsertMachine(ctx, twin) })
	wantCode(t, err, core.CodeConflict)
	if !strings.Contains(err.Error(), m.Target) || core.AsError(err).Field != "address" {
		t.Errorf("the message must name the address: %v", err)
	}
	wantCode(t, s.Update(ctx, func(tx core.Tx) error { return tx.RemoveMachine(ctx, "none", anna, now) }), core.CodeNotFound)
	// A statement that fails must not end the transaction: the caller may go on.
	update(t, s, func(tx core.Tx) error {
		if err := tx.InsertMachine(ctx, twin); err == nil {
			t.Error("the same address twice")
		}
		return tx.SetSetting(ctx, core.Setting{Key: "after", Value: []byte("1")})
	})
	get(t, s, func(r core.Reader) (core.Setting, error) { return r.Setting(ctx, "after") })
}

func TestCursors(t *testing.T) {
	s, _ := newStore(t)
	for i := range 5 {
		addMachine(t, s, fmt.Sprint("m", i))
	}
	list := func(cursor string, sort core.MachineSort, order core.Order) error {
		return s.View(ctx, func(r core.Reader) error {
			_, err := r.Machines(ctx, core.MachineFilter{}, sort, order, core.Page{Cursor: cursor, Limit: 2})
			return err
		})
	}
	first := get(t, s, func(r core.Reader) (core.List[core.Machine], error) {
		return r.Machines(ctx, core.MachineFilter{}, core.SortMachineName, core.Ascending, core.Page{Limit: 2})
	})
	if err := list(first.Next, core.SortMachineName, core.Ascending); err != nil {
		t.Fatal(err)
	}
	wantCode(t, list(first.Next, core.SortMachineName, core.Descending), core.CodeInvalid)
	wantCode(t, list(first.Next, core.SortMachineCreated, core.Ascending), core.CodeInvalid)
	for _, bad := range []string{"x", "%%%", encodeCursor(cursor{"mname", []any{"a"}}), encodeCursor(cursor{"mname", []any{"a", nil}}),
		encodeCursor(cursor{"mname", []any{"a", 1.5}}), encodeCursor(cursor{"mname", []any{[]any{}, "b"}}), strings.Repeat("A", 5000)} {
		wantCode(t, list(bad, core.SortMachineName, core.Ascending), core.CodeInvalid)
	}
	// A value in a cursor is an argument and never SQL.
	if err := list(encodeCursor(cursor{"mname", []any{"' OR 1=1 --", "x"}}), core.SortMachineName, core.Ascending); err != nil {
		t.Error(err)
	}
}

// TestUpgradeFromVersionOne: a database that version 1 made, with a filter that
// somebody saved, opens here with everything in it. A change of 0001 would make
// the console refuse it, so everything newer than version 1 has a number of its
// own.
func TestUpgradeFromVersionOne(t *testing.T) {
	known, err := migrations(migrationFiles)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "one.db")
	db, err := sql.Open("sqlite", dsn(path, "immediate"))
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	if err := (&Store{path: path, now: time.Now, write: db}).migrate(ctx, known[:1]); err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{
		"PRAGMA journal_mode = WAL",
		"INSERT INTO saved_filters (id, name, page, query, user_id, created_by, created_at, shared, dashboard) VALUES ('f1', 'Exposed', 'findings', 'verdict=exposed', NULL, '{}', 5, 1, 1)",
	} {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	if _, err := db.Exec("INSERT INTO saved_filters (id, name, page, query, created_by, created_at, shared, dashboard) VALUES ('f2', 'Tasks', 'tasks', '', '{}', 5, 1, 0)"); err == nil {
		t.Error("0001 is not that of version 1: it knows the pages of version 2")
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	s, err := Open(ctx, path, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if from, to, ok := s.Brought(); from != 1 || to != SchemaVersion() || !ok {
		t.Errorf("brought from %d to %d, %v", from, to, ok)
	}
	var name, query string
	if err := s.write.QueryRow("SELECT name, query FROM saved_filters WHERE id = 'f1'").Scan(&name, &query); err != nil || name != "Exposed" || query != "verdict=exposed" {
		t.Errorf("the saved filter is %q %q (%v)", name, query, err)
	}
	if _, err := s.write.Exec("INSERT INTO saved_filters (id, name, page, query, created_by, created_at, shared, dashboard) VALUES ('f2', 'Tasks', 'tasks', '', '{}', 5, 1, 0)"); err != nil {
		t.Error(err)
	}
	rows, err := s.write.Query("PRAGMA foreign_key_check")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	if rows.Next() {
		t.Error("a foreign key leads nowhere after the upgrade")
	}
}

// A full disk shows in the health check, and goes away by itself.
func TestTheHealthCheckOfAFullDisk(t *testing.T) {
	s, _ := newStore(t)
	pragma := func(text string) {
		t.Helper()
		if _, err := s.write.Exec("PRAGMA " + text); err != nil {
			t.Fatal(err)
		}
	}
	pragma("max_page_count = 1") // it cannot be less than what there is
	err := s.Update(ctx, func(tx core.Tx) error {
		return tx.SetSetting(ctx, core.Setting{Key: "large", Value: []byte(`"` + strings.Repeat("x", 1<<20) + `"`), UpdatedAt: now, UpdatedBy: anna})
	})
	if core.AsError(err) == nil || core.AsError(err).Message != "The disk of the console is full." || !s.full.Load() {
		t.Fatalf("no full disk: %v", err)
	}
	pragma("query_only = 1") // nothing at all can be stored
	if s.Ping(ctx) == nil || s.Ping(ctx) == nil {
		t.Error("the console is healthy and stores nothing")
	}
	pragma("query_only = 0")
	if err := s.Ping(ctx); err != nil || s.full.Load() {
		t.Errorf("there is room again: %v", err)
	}
}
