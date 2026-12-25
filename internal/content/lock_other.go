//go:build !(linux || darwin || freebsd || netbsd || openbsd || dragonfly)

package content

import "os"

// tryLock is a no-op on platforms without flock. Two pulls into one state
// directory at the same time are then not serialised. Each activation is
// still atomic, so the state stays consistent, but one pull can remove the
// other's unfinished set directory and make that pull fail.
func tryLock(f *os.File) (ok bool, err error) { return true, nil }

func unlock(f *os.File) {}
