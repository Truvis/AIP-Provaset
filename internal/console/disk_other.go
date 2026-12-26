//go:build !linux

package console

// diskOf knows nothing here: the console runs on Linux in every supported
// setup.
func diskOf(string) (free, size int64, ok bool) { return 0, 0, false }
