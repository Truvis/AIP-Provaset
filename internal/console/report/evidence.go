package report

import (
	"archive/zip"
	"bufio"
	"bytes"
	"compress/flate"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"hash"
	"hash/crc32"
	"io"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/report/frozen"
	"provaset/internal/console/report/lists"
)

// The evidence pack is one ZIP file with everything of a period. The other
// reports hold their data in memory. This one goes through the store row by
// row and keeps only the compressed files, so it has no limit of rows.

// packFile is one file on its way into the pack: compressed, with its digest.
type packFile struct {
	frozen.File
	out  bytes.Buffer
	pack *flate.Writer
	sum  hash.Hash
	crc  uint32
}

func newPackFile(name, what string) *packFile {
	f := &packFile{File: frozen.File{Name: name, What: what, Rows: -1}, sum: sha256.New()}
	f.pack, _ = flate.NewWriter(&f.out, flate.DefaultCompression)
	return f
}

func (f *packFile) Write(p []byte) (int, error) {
	f.sum.Write(p)
	f.crc = crc32.Update(f.crc, crc32.IEEETable, p)
	f.Size += int64(len(p))
	return f.pack.Write(p)
}

func (f *packFile) close() error {
	f.SHA256 = hex.EncodeToString(f.sum.Sum(nil))
	return f.pack.Close()
}

// packTable is a CSV file of the pack.
type packTable struct {
	*packFile
	buf   *bufio.Writer
	table core.TableWriter
}

func newPackTable(name, what string, columns ...string) (*packTable, error) {
	t := &packTable{packFile: newPackFile(name, what)}
	t.Rows = 0
	t.buf = bufio.NewWriterSize(t.packFile, 32<<10)
	var err error
	t.table, err = core.NewCSV(t.buf, columns)
	return t, err
}

func (t *packTable) row(cells ...any) error {
	t.Rows++
	return t.table.Row(cells...)
}

func (t *packTable) end() error {
	if err := t.table.Close(); err != nil {
		return err
	}
	if err := t.buf.Flush(); err != nil {
		return err
	}
	return t.close()
}

// interval is a time under an exception.
type interval struct {
	from, to time.Time
	alarm    bool
}

// evidence writes the files of the pack and fills the numbers of the document.
func (c *collector) evidence() ([]*packFile, error) {
	e := &frozen.Evidence{}
	c.doc.Evidence = e
	targets, scans, err := c.packScans(e)
	if err != nil {
		return nil, err
	}
	exceptions, covered, err := c.packExceptions()
	if err != nil {
		return nil, err
	}
	findings, err := c.packFindings(e, covered)
	if err != nil {
		return nil, err
	}
	events, err := c.packEvents()
	if err != nil {
		return nil, err
	}
	c.machineNumbers()
	c.contentNumbers()
	machines, err := c.packMachines(e)
	if err != nil {
		return nil, err
	}
	return []*packFile{scans.packFile, targets.packFile, findings.packFile, events.packFile, exceptions.packFile, machines.packFile}, nil
}

func (c *collector) packScans(e *frozen.Evidence) (targets, scans *packTable, err error) {
	if scans, err = newPackTable("scans.csv", "Every scan of the period, with start, end, state and content version", "scan_id", "trigger", "requested_by", "state", "strict", "content_version", "content_stale",
		"machines", "machines_failed", "machines_not_started", "created_at", "started_at", "finished_at"); err != nil {
		return nil, nil, err
	}
	if targets, err = newPackTable("scan_targets.csv", "Every machine of every scan, with its result", "scan_id", "machine_id", "machine", "address", "state", "error_kind", "access_level", "facts_not_read", "facts_lost",
		"detections_evaluated", "detections_failed", "detections_not_run", "started_at", "finished_at"); err != nil {
		return nil, nil, err
	}
	from, to := c.doc.Period.From, c.doc.Period.To
	all := c.def.Scope.All() && c.report.Owner == ""
	c.attempts = map[string][]attempt{}
	bands, _ := c.weeksOf(true)
	for _, b := range bands {
		e.Weeks = append(e.Weeks, frozen.Week{Monday: b})
	}
	stop := core.NotFoundf("end of the scans")
	err = each(c.ctx, func(p core.Page) (core.List[core.Scan], error) {
		return c.r.Scans(c.ctx, core.ScanFilter{Kind: core.KindScan}, p)
	}, func(s core.Scan) error {
		if s.CreatedAt.Before(from) {
			return stop
		}
		if !s.CreatedAt.Before(to) {
			return nil
		}
		machines, failed, skipped := 0, 0, 0
		err := each(c.ctx, func(p core.Page) (core.List[core.ScanTarget], error) { return c.r.ScanTargets(c.ctx, s.ID, nil, p) }, func(t core.ScanTarget) error {
			_, known := c.index[t.Machine.ID]
			if !known && !all {
				return nil
			}
			machines++
			switch t.State {
			case core.TargetFailed:
				failed++
			case core.TargetSkipped, core.TargetCancelled, core.TargetInterrupted, core.TargetQueued:
				skipped++
			case core.TargetCompleted:
				// The newest scan comes first, so the first good one is the last.
				if known && c.attempts[t.Machine.ID] == nil {
					c.attempts[t.Machine.ID] = []attempt{{at: t.FinishedAt, ok: true, access: t.Access, lost: t.Lost, scan: s.ID, content: s.ContentVersion, strict: s.Strict, evaluated: t.Evaluated, failed: t.Failed, notRun: t.WithoutProbe}}
				}
			}
			return targets.row(s.ID, t.Machine.ID, t.Machine.Name, addressOf(t.Target), string(t.State), string(t.ErrorKind), string(t.Access), strings.Join(t.Unknown, ", "), strings.Join(t.Lost, ", "),
				t.Evaluated, t.Failed, t.WithoutProbe, t.StartedAt, t.FinishedAt)
		})
		if err != nil || machines == 0 {
			return err
		}
		e.Scans++
		if failed > 0 {
			e.ScansWithError++
		}
		for i := len(e.Weeks) - 1; i >= 0; i-- {
			if w := &e.Weeks[i]; !s.CreatedAt.Before(w.Monday) || i == 0 {
				if failed > 0 {
					w.Errors++
				} else {
					w.Good++
				}
				break
			}
		}
		return scans.row(s.ID, string(s.Trigger), s.RequestedBy.Public(), string(s.State), s.Strict, int(s.ContentVersion), s.ContentStale, machines, failed, skipped, s.CreatedAt, s.StartedAt, s.FinishedAt)
	})
	if err != nil && err != error(stop) {
		return nil, nil, err
	}
	if err := targets.end(); err != nil {
		return nil, nil, err
	}
	return targets, scans, scans.end()
}

func (c *collector) packExceptions() (*packTable, map[string][]interval, error) {
	t, err := newPackTable("exceptions.csv", "Accepted risks and false alarms", "exception_id", "kind", "scope", "machine", "tag", "detection_id", "reason", "created_by", "created_at", "until", "extended", "findings_covered",
		"ended_at", "ended_by", "end_reason")
	if err != nil {
		return nil, nil, err
	}
	from, to := c.doc.Period.From, c.doc.Period.To
	covered := map[string][]interval{}
	err = each(c.ctx, func(p core.Page) (core.List[core.Exception], error) {
		return c.r.Exceptions(c.ctx, core.ExceptionFilter{}, p)
	}, func(x core.Exception) error {
		end := x.ExpiresAt
		if !x.EndedAt.IsZero() {
			end = x.EndedAt
		}
		if end.Before(from) || !x.CreatedAt.Before(to) {
			return nil
		}
		here := x.Machine == nil && c.def.Scope.All() && c.report.Owner == ""
		if x.Machine != nil {
			_, here = c.index[x.Machine.ID]
		}
		now := 0
		err := each(c.ctx, func(p core.Page) (core.List[core.CoveredFinding], error) { return c.r.CoveredFindings(c.ctx, x.ID, p) }, func(f core.CoveredFinding) error {
			if _, ok := c.index[f.Machine.ID]; !ok {
				return nil
			}
			here = true
			until := end
			if !f.Until.IsZero() && f.Until.Before(end) {
				until = f.Until
			} else if f.Until.IsZero() {
				now++
			}
			covered[f.FindingID] = append(covered[f.FindingID], interval{f.Since, until, x.Kind == core.ExceptionFalseAlarm})
			return nil
		})
		if err != nil || !here {
			return err
		}
		reason, by := x.Reason, x.CreatedBy
		if n := len(x.Extensions); n > 0 {
			reason, by = x.Extensions[n-1].Reason, x.Extensions[n-1].By
		}
		machine := ""
		if x.Machine != nil {
			machine = x.Machine.Name
		}
		return t.row(x.ID, string(x.Kind), string(x.Scope), machine, x.Tag, x.DetectionID, reason, by.Public(), x.CreatedAt, x.ExpiresAt, len(x.Extensions), now, x.EndedAt, x.EndedBy.Public(), string(x.EndReason))
	})
	if err != nil {
		return nil, nil, err
	}
	return t, covered, t.end()
}

// packFindings writes one row for each time a finding was open in the period.
func (c *collector) packFindings(e *frozen.Evidence, covered map[string][]interval) (*packTable, error) {
	t, err := newPackTable("findings.csv", "Every finding that was open at any time in the period", "finding_id", "machine_id", "machine", "address", "owner", "importance", "detection_id", "title", "package", "installed_version",
		"installed_after", "fixed_version", "verdict", "severity", "priority", "kev", "origin", "reviewed", "tier", "state_at_end", "first_seen_at", "opened_at", "closed_at", "days_open", "end_reason", "closing_scan_id", "due_at", "target_met", "content_version")
	if err != nil {
		return nil, err
	}
	from, to := c.doc.Period.From, c.doc.Period.To
	last := to.Add(-time.Millisecond)
	write := func(f *core.Finding, x *info, s snap, start time.Time, after string, closed time.Time, end core.SpanEnd, scan string, version int64) error {
		if !c.passes(s) {
			return nil
		}
		e.Findings++
		state, days := "open", frozen.Days(start, last)
		var met any
		switch {
		case !closed.IsZero() && closed.Before(to):
			days = frozen.Days(start, closed)
			if fixedBy(end) {
				state = "closed"
				e.Closed++
				if !x.dueAt.IsZero() && x.closedAt.Equal(closed) {
					met = !closed.After(x.dueAt)
				}
			} else {
				state = "left_without_fix"
				e.LeftWithoutFix++
			}
		default:
			closed, end, scan, after = time.Time{}, "", "", ""
			for _, v := range covered[f.ID] {
				if !v.from.After(last) && v.to.After(last) {
					state = "accepted"
					if v.alarm {
						state = "false_alarm"
					}
				}
			}
			switch state {
			case "accepted":
				e.Accepted++
			case "false_alarm":
				e.FalseAlarms++
			default:
				e.OpenAtEnd++
			}
		}
		m := c.doc.MachineList[x.machine]
		return t.row(f.ID, m.ID, m.Name, m.Address, x.owner, string(m.Importance), f.DetectionID, f.Title, f.Package, s.installed, after, f.FixedVersion, string(s.verdict), string(f.Severity), string(s.priority), s.kev, string(f.Origin),
			f.Reviewed, string(f.Tier), state, f.FirstSeenAt, start, closed, days, string(end), scan, x.dueAt, met, int(version))
	}

	// What was closed since the period began was open in it, when it had opened
	// before the period ended.
	var fixed []frozen.ClosedRow
	kinds := []core.EventKind{core.EventResolved, core.EventRetired, core.EventMachineRemoved}
	err = each(c.ctx, func(p core.Page) (core.List[core.FindingChangeRow], error) {
		return c.r.FindingChanges(c.ctx, core.ChangeFilter{From: from, To: c.now.Add(time.Millisecond), Kinds: kinds}, p)
	}, func(row core.FindingChangeRow) error {
		f := &row.Finding
		x := c.infoOf(f)
		s := snapOf(row.Event.Before)
		if x == nil || !s.open {
			return nil
		}
		start, err := c.episodeStart(event{x: x, before: s}, nil)
		if err != nil {
			return err
		}
		if !start.Before(to) {
			return nil
		}
		end := core.SpanEnd(row.Event.Reason)
		switch row.Event.Kind {
		case core.EventRetired:
			end = core.SpanRetired
		case core.EventMachineRemoved:
			end = core.SpanMachineRemoved
		}
		if end == "" {
			end = core.SpanEnd(core.ResolvedOther)
		}
		after := row.Event.After.InstalledVersion
		if row.Event.Kind != core.EventResolved {
			after = ""
		}
		if row.Event.At.Before(to) && fixedBy(end) && c.passes(s) {
			r := frozen.ClosedRow{Finding: x.id, Machine: x.machine, Owner: x.owner, Detection: x.detection, Title: x.title, Package: x.pkg, Source: x.fix.Package, Verdict: s.verdict, Priority: s.priority, KEV: s.kev, Before: s.installed, After: after,
				Fixed: x.fixed, FirstSeen: x.firstSeen, OpenedAt: start, ClosedAt: row.Event.At, Days: frozen.Days(start, row.Event.At), End: end, Scan: row.Event.ScanID}
			if x.closedAt.Equal(row.Event.At) {
				r.DueAt = x.dueAt
			}
			// The document of the pack shows the newest ones.
			if fixed = append(fixed, r); len(fixed) > 2*core.MaxReportRows {
				fixed = slices.Delete(fixed, 0, len(fixed)-core.MaxReportRows)
			}
		}
		return write(f, x, s, start, after, row.Event.At, end, row.Event.ScanID, row.Event.ContentVersion)
	})
	if err != nil {
		return nil, err
	}
	slices.Reverse(fixed)
	c.doc.Closed = &frozen.Closed{Rows: fixed[:min(len(fixed), core.MaxReportRows)]}

	n := newCounter(c)
	err = c.eachOpen(func(f core.Finding) error {
		x := c.infoOf(&f)
		if x == nil {
			return nil
		}
		x.full = &f
		n.add(x)
		if !f.OpenedAt.Before(to) {
			return nil
		}
		return write(&f, x, x.now, f.OpenedAt, "", time.Time{}, "", "", c.doc.Content.Version)
	})
	if err != nil {
		return nil, err
	}
	n.end()
	return t, t.end()
}

func (c *collector) packEvents() (*packTable, error) {
	t, err := newPackTable("finding_events.csv", "Every change of a finding, with its cause", "at", "finding_id", "machine_id", "machine", "detection_id", "event", "cause", "reason", "by", "verdict_before", "verdict_after",
		"priority_before", "priority_after", "installed_before", "installed_after", "under_exception", "scan_id", "content_version")
	if err != nil {
		return nil, err
	}
	err = each(c.ctx, func(p core.Page) (core.List[core.FindingChangeRow], error) {
		return c.r.FindingChanges(c.ctx, core.ChangeFilter{From: c.doc.Period.From, To: c.doc.Period.To}, p)
	}, func(row core.FindingChangeRow) error {
		if c.infoOf(&row.Finding) == nil {
			return nil
		}
		e := row.Event
		before, after := snapOf(e.Before), snapOf(&e.After)
		return t.row(e.At, e.FindingID, row.Finding.Machine.ID, row.Finding.Machine.Name, row.Finding.DetectionID, string(e.Kind), string(e.Cause), e.Reason, e.By.Public(), string(before.verdict), string(after.verdict),
			string(before.priority), string(after.priority), before.installed, after.installed, after.accepted, e.ScanID, int(e.ContentVersion))
	})
	if err != nil {
		return nil, err
	}
	return t, t.end()
}

func (c *collector) packMachines(e *frozen.Evidence) (*packTable, error) {
	t, err := newPackTable("machines.csv", "Every machine, with the day it was added and removed", "machine_id", "machine", "address", "access_kind", "platform", "tags", "owner", "importance", "state", "last_scan_at", "last_good_scan_at",
		"reason", "access_level", "facts_not_read", "facts_lost", "open_findings", "added_at", "removed_at", "version_data", "end_of_support", "version_gap", "waits_for_restart", "containers")
	if err != nil {
		return nil, err
	}
	for i, m := range c.doc.MachineList {
		state := string(m.State)
		if !m.RemovedAt.IsZero() {
			state = "removed"
			e.RemovedInTime = append(e.RemovedInTime, i)
		}
		if err := t.row(m.ID, m.Name, m.Address, string(m.Kind), m.OS, strings.Join(m.Tags, ", "), m.Owner, string(m.Importance), state, m.LastScan, m.LastGood, m.Reason, string(m.Access), strings.Join(m.Unknown, ", "), strings.Join(m.Lost, ", "),
			m.Open, m.AddedAt, m.RemovedAt, string(m.VersionState), m.EndOfSupport, m.VersionGap, m.Restart, m.Containers); err != nil {
			return nil, err
		}
	}
	return t, t.end()
}

// definition is what definition.json says about the pack.
type definition struct {
	Report   string                `json:"report_id"`
	Title    string                `json:"title"`
	Type     core.ReportType       `json:"type"`
	Program  string                `json:"program"`
	AsOf     time.Time             `json:"as_of"`
	Period   *frozen.Period        `json:"period"`
	Zone     string                `json:"zone"`
	Scope    frozen.Scope          `json:"scope"`
	Owner    string                `json:"owner,omitempty"`
	Content  frozen.Content        `json:"content"`
	Strict   bool                  `json:"strict"`
	Machines frozen.MachineNumbers `json:"machines"`
	Findings struct {
		Rows       int `json:"rows"`
		Open       int `json:"open_at_end"`
		Accepted   int `json:"accepted"`
		FalseAlarm int `json:"false_alarms"`
		Closed     int `json:"closed"`
		LeftNoFix  int `json:"left_without_fix"`
	} `json:"findings"`
}

// pack puts the files of an evidence pack together. pdf makes the document
// inside of it from the frozen data.
func pack(ctx context.Context, doc *frozen.Document, files []*packFile, pdf func(io.Writer) error) ([]byte, error) {
	d := definition{Report: doc.ID, Title: doc.Title, Type: doc.Type, Program: doc.Program, AsOf: doc.AsOf, Period: doc.Period, Zone: doc.Zone, Scope: doc.Scope, Owner: doc.Owner, Content: doc.Content, Strict: doc.Strict, Machines: doc.Machines}
	e := doc.Evidence
	d.Findings.Rows, d.Findings.Open, d.Findings.Accepted, d.Findings.FalseAlarm, d.Findings.Closed, d.Findings.LeftNoFix = e.Findings, e.OpenAtEnd, e.Accepted, e.FalseAlarms, e.Closed, e.LeftWithoutFix
	about := newPackFile("definition.json", "Scope, filters, time, program and content version")
	if err := writeJSON(about, d); err != nil {
		return nil, err
	}
	readme := newPackFile("README.txt", "What each file is and what it cannot prove")
	document := newPackFile("report.pdf", "This document")
	manifest := newPackFile("manifest.json", "Name, rows, size and SHA-256 of each file")

	list := append([]*packFile{readme, document}, files...)
	list = append(list, about, manifest)
	names := func() (out []frozen.File) {
		for _, f := range list {
			out = append(out, f.File)
		}
		return out
	}
	// The PDF names the files with their numbers. It cannot have its own
	// digest, and neither can the manifest.
	e.Files = names()
	if err := pdf(document); err != nil {
		return nil, err
	}
	if err := document.close(); err != nil {
		return nil, err
	}
	document.What = "The summary for reading, with the numbers of rows"
	if _, err := io.WriteString(readme, lists.Readme(doc, names())); err != nil {
		return nil, err
	}
	if err := readme.close(); err != nil {
		return nil, err
	}
	type entry struct {
		Name   string `json:"name"`
		Rows   *int   `json:"rows,omitempty"`
		Size   int64  `json:"size"`
		SHA256 string `json:"sha256"`
	}
	var entries []entry
	for _, f := range list[:len(list)-1] {
		x := entry{Name: f.Name, Size: f.Size, SHA256: f.SHA256}
		if f.Rows >= 0 {
			x.Rows = &f.Rows
		}
		entries = append(entries, x)
	}
	if err := writeJSON(manifest, map[string]any{"report_id": doc.ID, "as_of": doc.AsOf, "files": entries}); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	e.Files = names()

	var out bytes.Buffer
	z := zip.NewWriter(&out)
	for _, f := range list {
		w, err := z.CreateRaw(&zip.FileHeader{Name: f.Name, Method: zip.Deflate, Modified: doc.AsOf.UTC(), CRC32: f.crc, CompressedSize64: uint64(f.out.Len()), UncompressedSize64: uint64(f.Size)})
		if err != nil {
			return nil, err
		}
		if _, err := w.Write(f.out.Bytes()); err != nil {
			return nil, err
		}
		f.out = bytes.Buffer{}
	}
	if err := z.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func writeJSON(f *packFile, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	if _, err := f.Write(append(data, '\n')); err != nil {
		return err
	}
	return f.close()
}
