package collect

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	// Pure Go SQLite driver registered as "sqlite". go-rpmdb needs it for
	// the sqlite rpm database of RHEL 9 and later and of Fedora.
	_ "github.com/glebarez/go-sqlite"
	rpmdb "github.com/knqyf263/go-rpmdb/pkg"
)

// The rpm database of a target is a binary file from a machine that may be
// hostile, and the library that reads it does not defend itself: a crafted
// file of a few kilobytes makes it panic in a goroutine of its own, allocate
// without end or loop for ever. None of that can be contained inside this
// process. So the scanner starts itself once more, under the name
// rpmReaderArg0, and that process reads the file with a memory limit, a CPU
// limit and nothing else to lose. When it dies, one target has an unknown
// package list.

// rpmReaderArg0 is argv[0] of the reader process. init recognises it, so any
// program that links this package can serve as the reader, test binaries
// included. A user cannot reach it through a command line.
const rpmReaderArg0 = "provaset-rpmdb-reader"

// Limits of the reader process. Variables, so that tests can lower them.
var (
	// rpmReadTimeout is the time one database may take.
	rpmReadTimeout = 60 * time.Second
	// rpmReadMemory bounds the data segment of the reader.
	rpmReadMemory uint64 = 1 << 30
)

// rpmReaderSlots keeps the memory of the readers bounded when several
// targets have a database to read: one at a time.
var rpmReaderSlots = make(chan struct{}, 1)

// rpmRecord is one package as the reader prints it, one JSON value per line.
// The last line has Done set. Output without it was cut short.
type rpmRecord struct {
	Name    string `json:"n,omitempty"`
	Epoch   int    `json:"e,omitempty"`
	Version string `json:"v,omitempty"`
	Release string `json:"r,omitempty"`
	Arch    string `json:"a,omitempty"`
	Source  string `json:"s,omitempty"`
	Module  string `json:"m,omitempty"` // MODULARITYLABEL
	Vendor  string `json:"b,omitempty"`
	Done    bool   `json:"done,omitempty"`
	Error   string `json:"error,omitempty"`
}

func init() {
	if len(os.Args) == 3 && os.Args[0] == rpmReaderArg0 {
		rpmReaderMain(os.Args[1], os.Args[2])
	}
}

// rpmReaderMain is the whole life of the reader process. Its result goes to
// file descriptor 3, because the library prints to standard output.
func rpmReaderMain(file, memory string) {
	var limit uint64
	if _, err := fmt.Sscan(memory, &limit); err != nil || limit == 0 {
		os.Exit(2)
	}
	limitSelf(limit)
	out := os.NewFile(3, "result")
	w := bufio.NewWriter(out)
	enc := json.NewEncoder(w)
	fail := func(err error) {
		_ = enc.Encode(rpmRecord{Error: printable(err.Error(), 120)})
		_ = w.Flush()
		os.Exit(1)
	}
	idle := runtime.NumGoroutine()
	db, err := rpmdb.Open(file)
	if err != nil {
		fail(err)
	}
	pkgs, err := db.ListPackages()
	if err != nil {
		fail(err)
	}
	// The library reads in a goroutine that closes its channel also while it
	// panics, so the list can end early and look complete. Such a goroutine
	// never goes away: it takes the process down. Wait until it is gone.
	_ = db.Close()
	for deadline := time.Now().Add(5 * time.Second); runtime.NumGoroutine() > idle; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			fail(errRPMReader)
		}
	}
	for _, p := range pkgs {
		r := rpmRecord{Name: p.Name, Version: p.Version, Release: p.Release, Arch: p.Arch, Source: p.SourceRpm, Module: p.Modularitylabel, Vendor: p.Vendor}
		if p.Epoch != nil {
			r.Epoch = *p.Epoch
		}
		if err := enc.Encode(r); err != nil {
			os.Exit(1)
		}
	}
	if enc.Encode(rpmRecord{Done: true}) != nil || w.Flush() != nil {
		os.Exit(1)
	}
	os.Exit(0)
}

// limitSelf applies the limits of the reader process. A limit that cannot be
// set is not an error: the parent still stops the process at its deadline.
func limitSelf(memory uint64) {
	_ = syscall.Setrlimit(syscall.RLIMIT_DATA, &syscall.Rlimit{Cur: memory, Max: memory})
	_ = syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{})
	cpu := uint64(2 * rpmReadTimeout / time.Second)
	_ = syscall.Setrlimit(syscall.RLIMIT_CPU, &syscall.Rlimit{Cur: cpu, Max: cpu})
	// When the machine or the container runs out of memory first, this
	// process is the one to go and not the scanner.
	_ = os.WriteFile("/proc/self/oom_score_adj", []byte("1000"), 0o644)
	debug.SetMemoryLimit(int64(memory / 4 * 3))
}

// errRPMReader is the reason for every way the reader can end without a
// result.
var errRPMReader = errors.New("the reader stopped on unexpected data")

// readRPMDB lists the packages of a local rpm database file with a reader
// process. localPath is a private copy.
func readRPMDB(ctx context.Context, localPath string) ([]rpmRecord, error) {
	select {
	case rpmReaderSlots <- struct{}{}:
		defer func() { <-rpmReaderSlots }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	self := "/proc/self/exe" // right also after the file was replaced by an upgrade
	if _, err := os.Stat(self); err != nil {
		if self, err = os.Executable(); err != nil {
			return nil, fmt.Errorf("starting the reader: %w", err)
		}
	}
	r, w, err := os.Pipe()
	if err != nil {
		return nil, fmt.Errorf("starting the reader: %w", err)
	}
	defer r.Close()

	runCtx, cancel := context.WithTimeout(ctx, rpmReadTimeout)
	defer cancel()
	cmd := exec.CommandContext(runCtx, self)
	cmd.Args = []string{rpmReaderArg0, localPath, fmt.Sprint(rpmReadMemory)}
	// Nothing of the scanner's environment, which may hold a token.
	cmd.Env = []string{"GOTRACEBACK=none", "LC_ALL=C"}
	cmd.ExtraFiles = []*os.File{w}
	cmd.WaitDelay = 5 * time.Second
	err = cmd.Start()
	w.Close()
	if err != nil {
		return nil, fmt.Errorf("starting the reader: %w", err)
	}
	pkgs, readErr := readRPMRecords(io.LimitReader(r, maxPkgDBBytes))
	if readErr != nil {
		cancel()
	}
	waitErr := cmd.Wait()
	switch {
	case ctx.Err() != nil:
		return nil, ctx.Err()
	case errors.Is(readErr, ErrTooLarge), errors.Is(readErr, errPkgDB):
		return nil, readErr
	case runCtx.Err() == context.DeadlineExceeded:
		return nil, fmt.Errorf("the reader was not done after %s: %w", rpmReadTimeout, errPkgDB)
	case readErr != nil, waitErr != nil:
		return nil, fmt.Errorf("%w: %w", errRPMReader, errPkgDB)
	}
	return pkgs, nil
}

// readRPMRecords reads the reader's output up to its last line.
func readRPMRecords(r io.Reader) ([]rpmRecord, error) {
	dec := json.NewDecoder(r)
	var out []rpmRecord
	for {
		var rec rpmRecord
		if err := dec.Decode(&rec); err != nil {
			return nil, err
		}
		switch {
		case rec.Error != "":
			return nil, fmt.Errorf("%s: %w", strings.TrimSpace(printable(rec.Error, 120)), errPkgDB)
		case rec.Done:
			return out, nil
		case len(out) >= maxPackages:
			return nil, fmt.Errorf("more than %d packages: %w", maxPackages, ErrTooLarge)
		}
		out = append(out, rec)
	}
}
