package engine

import (
	"context"

	"provaset/internal/console/core"
	"provaset/internal/model"
	"provaset/internal/policy"
	"provaset/internal/scan"
)

// realTests prepares the real tests of a scan (docs/REAL_TESTS.md): the rules that hold now,
// what the console knows about the machine, the way over the dialer that checks every
// address and that a stop closes, and a line in the log for each test.
func (e *Engine) realTests(ctx context.Context, m core.Machine, opts *scan.Options) error {
	if err := e.opts.Store.View(ctx, func(r core.Reader) (err error) { opts.Rules, err = core.StoredTestRules(ctx, r); return err }); err != nil {
		return err
	}
	opts.Subject = func(target string) policy.Subject { return policy.Subject{Target: target, Tags: m.Tags} }
	opts.Dial = e.dial(ctx, &connection{kind: m.Kind}) // what happens to it says nothing about the scan
	opts.OnTried = func(_ string, t model.Tried) {
		e.log.Info("a real test", "machine", m.Name, "test", t.Test, "class", t.Class, "result", t.Result, "to", t.To, "took_ms", t.TookMS, "reason", core.Visible(t.Reason, 300))
	}
	return nil
}
