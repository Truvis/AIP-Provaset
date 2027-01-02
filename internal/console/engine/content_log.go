package engine

import (
	"context"
	"strconv"
	"strings"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/runlog"
	"provaset/internal/content"
	"provaset/internal/model"
)

// saveLog stores the log of one look for new content: the files that could not be
// used, the detections that were left out, and whether something was new. The
// address of the source is not in it, because it can hold a name.
func (c *Content) saveLog(ctx context.Context, log *runlog.Recorder, begin time.Time, before *activeSet, set *content.Set, failure error) {
	end := runlog.End{}
	about := core.RunLog{}
	switch {
	case failure != nil:
		log.Step(begin, model.TraceEvent{Stage: model.StageRead, Event: model.TraceContent, Result: model.TraceFailed, Why: model.CauseOf(failure.Error()), Msg: pullProblem(failure)})
		end.Result, about.What = core.LogFailed, "No content came from the source. The one in use stays"
		if text := pullProblem(failure); strings.HasPrefix(text, core.ContentRefused) {
			about.What = core.ContentRefused + " The one in use stays"
		}
	case set.Index == nil:
		return
	default:
		about.ContentVersion = set.Index.ContentVersion
		old := map[string]string{}
		if before != nil {
			for id, e := range before.entries {
				old[id] = e.SHA256
			}
		}
		fresh := 0
		for _, e := range set.Index.Entries {
			if before != nil && old[e.ID] != e.SHA256 {
				if fresh++; fresh <= 200 {
					log.Tracer().Add(model.TraceNormal, begin, model.TraceEvent{Stage: model.StageRead, Event: model.TraceContent, Result: model.TraceOK, Detection: e.ID, Path: e.Path})
				}
			}
		}
		for _, s := range set.Skipped {
			log.Step(begin, model.TraceEvent{Stage: model.StageRead, Event: model.TraceContent, Result: model.TraceFailed, Why: model.CauseOf(s.Reason), Detection: s.ID, Path: s.Path, Msg: s.Reason})
		}
		for _, b := range set.Rows.Bundles() {
			if b.Status != model.BundleCurrent {
				log.Step(begin, model.TraceEvent{Stage: model.StageRead, Event: model.TraceContent, Result: model.TraceFailed, Why: model.CauseOf(b.Reason), Path: b.Path, Msg: b.Reason})
			}
		}
		switch version := strconv.FormatInt(about.ContentVersion, 10); {
		case before != nil && before.version == about.ContentVersion:
			about.What = "Nothing new. Version " + version + " stays in use"
		default:
			about.What = "Version " + version + " is in use, with " + core.Plural(len(set.Detections), "detection", "detections")
		}
		log.Step(begin, model.TraceEvent{Stage: model.StageStore, Event: model.TraceContent, Result: model.TraceOK, Count: len(set.Detections), Changed: fresh})
	}
	rec := log.Record(end)
	rec.ContentVersion, rec.ObjectID = about.ContentVersion, strconv.FormatInt(about.ContentVersion, 10)
	if rec.Problems == 0 || failure != nil {
		rec.What = about.What
	}
	if err := c.opts.Store.Update(ctx, func(tx core.Tx) error { return tx.SaveRunLog(ctx, rec) }); err != nil && ctx.Err() == nil {
		c.log.Warn("the log of the look for content could not be stored", "error", err)
	}
}
