package console

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"provaset/internal/console/core"
)

// backupNote stands in the data directory and says when the last backup was
// made. It names no path: whoever can read it learns nothing about the copy.
const backupNote = "last-backup.json"

type backupMade struct {
	At   time.Time `json:"at"`
	Size int64     `json:"size"`
}

func noteBackup(cfg *Config, output string, now time.Time) {
	fi, err := os.Stat(output)
	if err != nil {
		return
	}
	data, err := json.Marshal(backupMade{At: now.UTC().Truncate(time.Second), Size: fi.Size()})
	if err != nil {
		return
	}
	name := filepath.Join(cfg.DataDir, backupNote)
	if os.WriteFile(name+".new", data, 0o600) == nil {
		_ = os.Rename(name+".new", name)
	}
}

// hostOf looks at the disk under the database and at the last backup.
func hostOf(cfg *Config, now func() time.Time) func() (core.ConsoleAbout, error) {
	if now == nil {
		now = time.Now
	}
	started := now().UTC()
	return func() (core.ConsoleAbout, error) {
		out := core.ConsoleAbout{StartedAt: started}
		for _, name := range []string{cfg.DatabaseFile(), cfg.DatabaseFile() + "-wal"} {
			if fi, err := os.Stat(name); err == nil {
				out.Database += fi.Size()
			}
		}
		out.DiskFree, out.DiskSize, out.DiskKnown = diskOf(cfg.DataDir)
		var made backupMade
		if data, err := os.ReadFile(filepath.Join(cfg.DataDir, backupNote)); err == nil && len(data) < 1000 && json.Unmarshal(data, &made) == nil {
			out.BackupAt, out.BackupSize = made.At, made.Size
		}
		return out, nil
	}
}
