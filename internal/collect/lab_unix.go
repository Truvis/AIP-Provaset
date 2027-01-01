//go:build !windows

package collect

import (
	"io/fs"
	"os"
	"runtime/debug"
	"syscall"
	"time"
)

func identityOf(fi fs.FileInfo) fileID {
	id := fileID{size: fi.Size(), mtime: fi.ModTime().Unix(), dir: fi.IsDir()}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		id.dev, id.ino, id.ctime = uint64(st.Dev), st.Ino, st.Ctim.Sec
	}
	return id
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
