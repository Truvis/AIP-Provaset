//go:build !(linux || darwin || freebsd || netbsd || openbsd || dragonfly)

package console

import "os"

// tryLock does nothing on platforms without flock. Two consoles on one data
// directory are then not noticed.
func tryLock(*os.File) (ok bool, err error) { return true, nil }
