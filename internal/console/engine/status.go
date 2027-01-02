package engine

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/content"
	"provaset/internal/scan"
)

// maxStatus bounds the file of the helper.
const maxStatus = 16 << 10

// helperStatus reads what the containers beside the console say about the version
// data: scripts/tools/helper.py writes the file. It is nil when there is none,
// which is the case for every console that compose.yaml has not started.
//
// The file is no part of the content and is not signed. Nothing but a line on a
// page comes from it, so every text in it is cut and cleaned here.
func helperStatus(file string, now time.Time) *core.HelperStatus {
	if file == "" {
		return nil
	}
	silent := &core.HelperStatus{State: core.HelperSilent}
	f, err := os.Open(file)
	if err != nil {
		return silent
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxStatus+1))
	var s core.HelperStatus
	if err != nil || len(data) > maxStatus || json.Unmarshal(data, &s) != nil || !s.State.Valid() || now.Sub(s.WrittenAt) > helperSilence {
		return silent
	}
	s.Part, s.Now, s.Problem, s.Version = core.Visible(s.Part, 60), core.Visible(s.Now, 200), core.Visible(s.Problem, 500), core.Visible(s.Version, 40)
	s.OtherVersion = s.Version != "" && s.Version != scan.Version()
	return &s
}

// helperSilence is after what time a helper that writes nothing counts as gone.
// It writes every half minute, and a signature over all version data takes
// minutes.
const helperSilence = 20 * time.Minute

// sourceWatch is how often a source that is a directory is looked at. New content
// is in use a moment after it was signed, and nobody has to press a button.
var sourceWatch = 10 * time.Second // shorter in tests

// sourceMark tells whether the signature in a source directory is another one than
// before. It is the file that is written last. "" for a source with an address.
func (c *Content) sourceMark() string {
	dir, ok := content.SourceDir(c.opts.Source)
	if !ok {
		return ""
	}
	fi, err := os.Stat(filepath.Join(dir, content.SignatureFile))
	if err != nil {
		return "none"
	}
	return strings.Join([]string{strconv.FormatInt(fi.ModTime().UnixNano(), 10), strconv.FormatInt(fi.Size(), 10)}, " ")
}

// waitFor waits for d. fresh is true when a source directory got new content
// before that, and ok is false when ctx has ended.
func (c *Content) waitFor(ctx context.Context, d time.Duration, seen string) (fresh, ok bool) {
	if seen == "" {
		return false, sleep(ctx, d)
	}
	for left := d; left > 0; left -= sourceWatch {
		if !sleep(ctx, min(left, sourceWatch)) {
			return false, false
		}
		if now := c.sourceMark(); now != seen && now != "none" {
			return true, true
		}
	}
	return false, true
}
