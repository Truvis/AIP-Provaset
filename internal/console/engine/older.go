package engine

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/content"
	"provaset/internal/scan"
)

// The logs explain a scan with the content that it used (internal/console/logs). So
// a version stays on the disk while the facts of a scan with it are there. One of
// them is in memory for a few minutes, because each has the size of the active one.

const olderFor = 5 * time.Minute

type olderSet struct {
	mu      sync.Mutex
	version int64
	set     *content.Set
	drop    *time.Timer
}

// wanted says which older versions a stored facts document was made with. When the
// database does not answer, nothing is deleted.
func (c *Content) wanted(ctx context.Context) func(version int64) bool {
	var list []int64
	if err := c.opts.Store.View(ctx, func(r core.Reader) (err error) { list, err = r.ContentOfFacts(ctx); return err }); err != nil {
		if ctx.Err() == nil {
			c.log.Warn("it is not known which older content is still needed", "error", err)
		}
		return func(int64) bool { return true }
	}
	return func(version int64) bool { return slices.Contains(list, version) }
}

// SetOf returns the content of a version, or the active one when it is not there any
// more. Version 0 asks for the active one. The set is nil when there is none.
func (c *Content) SetOf(ctx context.Context, version int64) (*content.Set, int64, error) {
	a, err := c.current(ctx)
	if err != nil || a == nil {
		return nil, 0, err
	}
	if version == 0 || version == a.version || c.opts.StateDir == "" {
		return a.set, a.version, nil
	}
	c.older.mu.Lock()
	defer c.older.mu.Unlock()
	if c.older.set == nil || c.older.version != version {
		set, err := content.LoadVersion(c.opts.StateDir, version, scan.Validate, scan.Checks())
		if err != nil {
			if !errors.Is(err, content.ErrNoContent) {
				c.log.Warn("an older version of the content cannot be used", "version", version, "error", err)
			}
			return a.set, a.version, nil
		}
		c.older.set, c.older.version = set, version
	}
	if c.older.drop != nil {
		c.older.drop.Stop()
	}
	set := c.older.set
	c.older.drop = time.AfterFunc(olderFor, func() {
		c.older.mu.Lock()
		defer c.older.mu.Unlock()
		if c.older.set == set {
			c.older.set = nil
		}
	})
	return set, version, nil
}
