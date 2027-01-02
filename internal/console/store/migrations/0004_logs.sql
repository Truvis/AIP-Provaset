-- The logs of scans and the facts behind them: docs/CONSOLE_NEXT.md N8 and
-- docs/research/audiences.md section 3. The conventions are those of
-- 0001_initial.sql.

-- What was read on a machine, by its content: a machine that did not change costs
-- nothing the second time, and two machines that are alike share one document. It
-- has no name and no address of the machine and no time.
CREATE TABLE facts_documents (
    seq      INTEGER PRIMARY KEY,
    sha256   TEXT NOT NULL UNIQUE,
    bytes    INTEGER NOT NULL,                         -- before compression
    contents BLOB NOT NULL                             -- gzip of model.Facts as JSON
) STRICT;

-- One row for each machine in a scan, each search of a network and each look for
-- new content. The lines are gzip of model.TraceEvent, one JSON object in a line, in
-- three parts, because each level is kept for a time of its own.
CREATE TABLE run_logs (
    seq             INTEGER PRIMARY KEY,
    id              TEXT NOT NULL UNIQUE,
    kind            TEXT NOT NULL CHECK (kind IN ('ssh', 'web', 'rootfs', 'access', 'discovery', 'content')),
    scan_id         TEXT REFERENCES scans(id) ON DELETE CASCADE,       -- NULL for a search and for content
    position        INTEGER,
    machine_id      TEXT REFERENCES machines(id) ON DELETE CASCADE,    -- its log says what is installed there
    object_id       TEXT NOT NULL DEFAULT '',          -- the search, or the version of the content
    object_name     TEXT NOT NULL,                     -- the name of the machine at that time, the network, the version
    level           TEXT NOT NULL CHECK (level IN ('steps', 'normal', 'everything')),
    result          TEXT NOT NULL CHECK (result IN ('read', 'part', 'failed', 'cancelled')),
    cause           TEXT NOT NULL DEFAULT '',          -- one of core.LogCauses
    what            TEXT NOT NULL,                     -- the same in a sentence, without a path
    problems        INTEGER NOT NULL,
    unclear         INTEGER NOT NULL,                  -- detections without a clear answer
    lines           INTEGER NOT NULL,
    dropped         INTEGER NOT NULL,                  -- lines over the limit of one log
    stages_json     TEXT NOT NULL,                     -- core.LogStage for each one
    engine          TEXT NOT NULL,
    content_version INTEGER NOT NULL,
    facts           INTEGER REFERENCES facts_documents(seq),
    started_at      INTEGER NOT NULL,
    took_ms         INTEGER NOT NULL,
    steps           BLOB NOT NULL,                     -- the level "steps"
    detail          BLOB,                              -- what "normal" adds, NULL after its time
    extra           BLOB,                              -- what "everything" adds, NULL after its time
    UNIQUE (scan_id, position)
) STRICT;
CREATE INDEX run_logs_machine ON run_logs(machine_id, started_at, kind, result) WHERE machine_id IS NOT NULL;
CREATE INDEX run_logs_started ON run_logs(started_at, id);
-- Everything that the numbers beside a list need. Without it each of them reads the
-- pages of the lines too.
CREATE INDEX run_logs_numbers ON run_logs(kind, result, cause, started_at, machine_id, level, problems, unclear, took_ms);
CREATE INDEX run_logs_facts ON run_logs(facts) WHERE facts IS NOT NULL;
CREATE INDEX run_logs_detail ON run_logs(started_at) WHERE detail IS NOT NULL OR extra IS NOT NULL;

-- The lines that somebody should look at. "The same line elsewhere" reads them, so that
-- no blob has to be opened for it.
CREATE TABLE run_problems (
    run  INTEGER NOT NULL REFERENCES run_logs(seq) ON DELETE CASCADE,
    n    INTEGER NOT NULL,                             -- the number of the line
    same TEXT NOT NULL,                                -- core.SameLine: what it is about and why, without the machine
    PRIMARY KEY (run, n)
) STRICT, WITHOUT ROWID;
CREATE INDEX run_problems_same ON run_problems(same, run);

-- The detections that suffer from them, once for each run.
CREATE TABLE run_detections (
    detection TEXT NOT NULL,
    run       INTEGER NOT NULL REFERENCES run_logs(seq) ON DELETE CASCADE,
    state     INTEGER NOT NULL,                        -- 0: something it wanted was not read, 1: no clear answer, 2: no result at all
    PRIMARY KEY (detection, run)
) STRICT, WITHOUT ROWID;
CREATE INDEX run_detections_run ON run_detections(run);

-- Machines whose next scans write everything down, for a day at most.
CREATE TABLE log_everything (
    machine_id TEXT PRIMARY KEY REFERENCES machines(id) ON DELETE CASCADE,
    until      INTEGER NOT NULL,
    asked_by   TEXT NOT NULL
) STRICT;

-- The level that somebody has chosen for one scan. '' is the usual one.
ALTER TABLE scans ADD COLUMN log_level TEXT NOT NULL DEFAULT '' CHECK (log_level IN ('', 'steps', 'normal', 'everything'));
