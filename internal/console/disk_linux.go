package console

import "syscall"

// diskOf returns what a program without special rights can still use on the disk
// of a directory, and how large the disk is.
func diskOf(dir string) (free, size int64, ok bool) {
	var s syscall.Statfs_t
	if err := syscall.Statfs(dir, &s); err != nil {
		return 0, 0, false
	}
	return int64(s.Bavail) * s.Bsize, int64(s.Blocks) * s.Bsize, true
}
