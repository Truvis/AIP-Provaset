package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"provaset/internal/model"
)

// errHelp is returned by a command that was asked for its usage.
var errHelp = flag.ErrHelp

// flags is a flag set that reports errors instead of printing them and that
// accepts flags and other arguments in any order.
type flags struct{ *flag.FlagSet }

func newFlags(name string) flags {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	return flags{fs}
}

// parse reads the flags and returns the other arguments. Everything after a
// "--" is an argument.
func (f flags) parse(args []string) ([]string, error) {
	var rest []string
	for {
		if err := f.FlagSet.Parse(args); err != nil {
			if err == flag.ErrHelp {
				return nil, errHelp
			}
			return nil, usageError{err.Error()}
		}
		left := f.Args()
		if n := len(args) - len(left); n > 0 && args[n-1] == "--" {
			return append(rest, left...), nil
		}
		if len(left) == 0 {
			return rest, nil
		}
		rest = append(rest, left[0])
		args = left[1:]
	}
}

// given reports whether a flag was on the command line.
func (f flags) given(name string) bool {
	found := false
	f.Visit(func(fl *flag.Flag) { found = found || fl.Name == name })
	return found
}

// stringList is a flag that may be repeated.
type stringList []string

func (l *stringList) String() string { return strings.Join(*l, ", ") }
func (l *stringList) Set(s string) error {
	*l = append(*l, s)
	return nil
}

// age is a duration flag that is not negative.
type age time.Duration

func (d *age) String() string { return time.Duration(*d).String() }
func (d *age) Set(s string) error {
	v, err := time.ParseDuration(s)
	if err != nil || v < 0 {
		return usagef("want a duration such as 720h, with the hour as the largest unit")
	}
	*d = age(v)
	return nil
}

// readCapped reads a file of at most max bytes.
func readCapped(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, usagef("%s is larger than %d bytes", path, max)
	}
	return data, nil
}

// readDetection reads a detection file. A file that is over the size cap is
// returned cut one byte past it, so that the lint reports the size.
func readDetection(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, model.MaxDetectionBytes+1))
}

// checkOutput reports whether writeFile can write to path, without changing
// what is there. It is asked before a scan, so that a typing mistake does
// not cost the work of the scan. The error names the path as it was given.
func checkOutput(path string) error {
	fi, err := os.Stat(path)
	switch {
	case err == nil && fi.IsDir():
		return fmt.Errorf("%s is a directory", path)
	case err == nil && !fi.Mode().IsRegular():
		return nil // a pipe or a device
	case err == nil:
		if real, err := filepath.EvalSymlinks(path); err == nil {
			path = real
		}
	case !errors.Is(err, fs.ErrNotExist):
		return reworded(path, err)
	}
	dir := filepath.Dir(path)
	if fi, err := os.Stat(dir); err != nil {
		return fmt.Errorf("%s: the directory %s: %w", path, dir, cause(err))
	} else if !fi.IsDir() {
		return fmt.Errorf("%s: %s is not a directory", path, dir)
	}
	f, err := os.CreateTemp(dir, ".provaset-*.tmp")
	if err != nil {
		return reworded(path, err)
	}
	f.Close()
	return os.Remove(f.Name())
}

// reworded puts the path the user gave in the place of the temporary file an
// error is about.
func reworded(path string, err error) error { return fmt.Errorf("%s: %w", path, cause(err)) }

func cause(err error) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	return err
}

// writeFile replaces path with data in one step: a reader sees the old file
// or the complete new one. A path that is there and is not a regular file,
// such as /dev/stdout or a pipe, is written to and not replaced.
func writeFile(path string, data []byte, mode os.FileMode) error {
	if fi, err := os.Stat(path); err == nil {
		if !fi.Mode().IsRegular() {
			f, err := os.OpenFile(path, os.O_WRONLY, 0)
			if err != nil {
				return err
			}
			if _, err := f.Write(data); err != nil {
				f.Close()
				return err
			}
			return f.Close()
		}
		// Replace what a symbolic link points to and not the link.
		if real, err := filepath.EvalSymlinks(path); err == nil {
			path = real
		}
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".provaset-*.tmp")
	if err != nil {
		return reworded(path, err)
	}
	done := false
	defer func() {
		if !done {
			os.Remove(tmp.Name())
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	done = true
	return nil
}

// oneLine makes text safe for a terminal or a log line. Error text can come
// from a scanned host.
func oneLine(s string) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\t' || r == '\r':
			return ' '
		case !unicode.IsPrint(r):
			return '?'
		}
		return r
	}, s)
	return strings.Join(strings.Fields(s), " ")
}
