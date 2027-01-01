//go:build windows

package collect

import "io/fs"

// Only for the lab on real Windows machines. The scanner itself runs on Linux.

func identityOf(fi fs.FileInfo) fileID {
	return fileID{size: fi.Size(), mtime: fi.ModTime().Unix(), dir: fi.IsDir()}
}

func limitSelf(uint64) {}
