package engine

import (
	"context"
	"errors"

	"provaset/internal/content"
	"provaset/internal/outside/recognise"
)

// deviceRules are the rules for recognising devices of one version of the
// content.
type deviceRules struct {
	index string // digest of the index that they belong to
	rules *recognise.Rules
}

// DeviceRules returns the rules that a search of a network uses. nil means that
// the content has none: devices are then found and not named.
func (c *Content) DeviceRules() *recognise.Rules {
	if r := c.devices.Load(); r != nil {
		return r.rules
	}
	return nil
}

// useDeviceRules loads the rules that belong to a set, from the source or from
// the state directory. A set without them is as good for scans as one with
// them, so a problem here never stops anything.
func (c *Content) useDeviceRules(ctx context.Context, a *activeSet, fetch bool) {
	if a == nil || a.set.IndexSHA256 == "" {
		return
	}
	if old := c.devices.Load(); old != nil && old.index == a.set.IndexSHA256 {
		return
	}
	var set *recognise.Set
	var err error
	if fetch {
		set, err = content.PullFingerprints(ctx, content.PullOptions{Source: c.opts.Source, TrustDir: c.opts.TrustDir, StateDir: c.opts.StateDir}, a.set)
	} else {
		set, err = content.LoadFingerprints(c.opts.StateDir, c.opts.TrustDir, a.set)
	}
	switch {
	case err == nil:
		c.devices.Store(&deviceRules{a.set.IndexSHA256, recognise.NewRules(set.Products)})
		c.log.Info("rules for recognising devices are in use", "products", len(set.Products))
		return
	case errors.Is(err, content.ErrNoFingerprints):
		c.log.Info("the content has no rules for recognising devices, so a search finds them and can not name them", "reason", err.Error())
	case ctx.Err() == nil:
		c.log.Warn("the rules for recognising devices are not used", "error", err)
	}
	// Rules of an older version may have been taken back.
	c.devices.Store(nil)
}
