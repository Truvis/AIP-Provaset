-- The tables of docs/CONSOLE.md section 4.
--
-- Conventions
--   *_at        UTC, milliseconds since 1970. 0 means "not yet" or "never".
--   *_sealed    a secret as the vault encrypted it. Every such column is
--               listed in secrets.go, and a test compares both lists.
--   *_by        an actor as JSON (also requested_by, reviewer and by_actor): {"kind", "id", "name"}. The name is a copy,
--               so records keep it when the user is deleted. '' means nobody.
--   *_json      JSON of a type in internal/console/core or internal/model.
--   id          random, 130 bits. Never sequential.
--   seq         a small number for the same row. It never leaves the store
--               except inside an opaque cursor. Columns named finding, machine,
--               scan, detection, package and fix hold it, those named *_id hold
--               the id. Findings, events and spans are the big tables, and a
--               query over half a million rows compares numbers three times as
--               fast as text.
--   facet       verdict with origin, priority, two flags and the kind of
--               exception in one number, so that a filter and a count look at
--               one column.
--   end_at, end_day   a span that lasts has the last moment of the year 9999,
--               so that "open at time t" is one comparison.

CREATE TABLE users (
    id                  TEXT PRIMARY KEY,
    name                TEXT NOT NULL,
    name_key            TEXT NOT NULL UNIQUE,          -- lower case
    display_name        TEXT NOT NULL,                 -- the only name that reports show
    password_hash       TEXT NOT NULL,
    roles               TEXT NOT NULL,                 -- sorted, separated by a comma
    disabled            INTEGER NOT NULL DEFAULT 0,
    must_change         INTEGER NOT NULL DEFAULT 0,
    totp_secret_sealed  BLOB,                          -- NULL: one-time codes are off
    totp_last_step      INTEGER NOT NULL DEFAULT 0,
    recovery_json       TEXT NOT NULL DEFAULT '[]',    -- hashes of unused codes
    created_at          INTEGER NOT NULL,
    password_changed_at INTEGER NOT NULL,
    last_login_at       INTEGER NOT NULL DEFAULT 0
) STRICT;

CREATE TABLE sessions (
    hash         BLOB PRIMARY KEY,
    user_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at   INTEGER NOT NULL,
    last_seen_at INTEGER NOT NULL,
    expires_at   INTEGER NOT NULL,
    proof_at     INTEGER NOT NULL DEFAULT 0,
    code_pending INTEGER NOT NULL DEFAULT 0,
    user_agent   TEXT NOT NULL DEFAULT '',
    address      TEXT NOT NULL DEFAULT ''
) STRICT, WITHOUT ROWID;
CREATE INDEX sessions_user ON sessions(user_id);

CREATE TABLE api_tokens (
    id           TEXT PRIMARY KEY,
    name         TEXT NOT NULL,
    hash         BLOB NOT NULL UNIQUE,
    prefix       TEXT NOT NULL,
    roles        TEXT NOT NULL,
    user_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at   INTEGER NOT NULL,
    expires_at   INTEGER NOT NULL,
    last_used_at INTEGER NOT NULL DEFAULT 0,
    last_used_from TEXT NOT NULL DEFAULT '',           -- address of the client
    revoked_at   INTEGER NOT NULL DEFAULT 0
) STRICT;
CREATE INDEX api_tokens_user ON api_tokens(user_id);

CREATE TABLE credentials (
    id                 TEXT PRIMARY KEY,
    name               TEXT NOT NULL UNIQUE COLLATE NOCASE,
    kind               TEXT NOT NULL CHECK (kind = 'ssh_key'),
    public_key         TEXT NOT NULL,
    fingerprint        TEXT NOT NULL,
    generated          INTEGER NOT NULL,
    private_key_sealed BLOB NOT NULL,
    passphrase_sealed  BLOB,
    created_by         TEXT NOT NULL,
    created_at         INTEGER NOT NULL,
    last_used_at       INTEGER NOT NULL DEFAULT 0
) STRICT;

CREATE TABLE machines (
    seq               INTEGER PRIMARY KEY,
    id                TEXT NOT NULL UNIQUE,
    name              TEXT NOT NULL COLLATE NOCASE,
    kind              TEXT NOT NULL CHECK (kind IN ('ssh', 'web', 'rootfs')),
    target            TEXT NOT NULL,                  -- canonical, so the same text is the same place
    credential_id     TEXT REFERENCES credentials(id),   -- a key in use cannot be deleted
    enabled           INTEGER NOT NULL DEFAULT 1,
    disabled_at       INTEGER NOT NULL DEFAULT 0,
    notes             TEXT NOT NULL DEFAULT '',
    importance        TEXT NOT NULL DEFAULT 'normal' CHECK (importance IN ('low', 'normal', 'high')),
    internet          TEXT NOT NULL DEFAULT 'unknown' CHECK (internet IN ('yes', 'no', 'unknown')),
    owner             TEXT NOT NULL DEFAULT '' COLLATE NOCASE,
    host_key          TEXT NOT NULL DEFAULT 'none',    -- summary of host_keys, kept by the store
    access_checked_at INTEGER NOT NULL DEFAULT 0,      -- the last access check, with its result
    access_json       TEXT NOT NULL DEFAULT '',
    access_level      TEXT NOT NULL DEFAULT '' CHECK (access_level IN ('', 'full', 'reduced', 'none')),
    error_kind        TEXT NOT NULL DEFAULT '',
    facts_json        TEXT NOT NULL DEFAULT '[]',      -- groups of facts that the last good scan read
    unknown_json      TEXT NOT NULL DEFAULT '[]',      -- names of facts that it could not read
    lost_json         TEXT NOT NULL DEFAULT '[]',      -- those that could be read before
    access_since      INTEGER NOT NULL DEFAULT 0,
    read_until        INTEGER NOT NULL DEFAULT 0,        -- the last good scan that could read what is lost now
    last_scan_at      INTEGER NOT NULL DEFAULT 0,
    last_try_at       INTEGER NOT NULL DEFAULT 0,      -- when the last scan of it began, also one that never came to its end
    last_good_scan_at INTEGER NOT NULL DEFAULT 0,
    last_good_scan    INTEGER,                         -- scans.seq. Open findings refer to it, see findings.last_seen_at
    last_error        TEXT NOT NULL DEFAULT '',
    os                TEXT NOT NULL DEFAULT '',
    -- What the version data covered at the last good scan: core.VersionCheck.
    version_state     TEXT NOT NULL DEFAULT '' CHECK (version_state IN ('', 'full', 'partial', 'none', 'unread', 'undecided')),
    end_of_support    TEXT NOT NULL DEFAULT '',        -- the last day of support, once it is over
    version_json      TEXT NOT NULL DEFAULT '',
    old_programs_json TEXT NOT NULL DEFAULT '',        -- core.OldProgram: what runs since before an update. '': nothing
    containers_json   TEXT NOT NULL DEFAULT '',        -- model.Containers at the last good scan, which did not look into them. '': nobody looked for any
    created_by        TEXT NOT NULL,
    created_at        INTEGER NOT NULL,
    removed_at        INTEGER NOT NULL DEFAULT 0       -- not 0: hidden, and purged later
) STRICT;
-- The address of a deleted machine is free again.
CREATE UNIQUE INDEX machines_target ON machines(target) WHERE removed_at = 0;
CREATE INDEX machines_name ON machines(name, id);
CREATE INDEX machines_credential ON machines(credential_id);
CREATE INDEX machines_removed ON machines(removed_at) WHERE removed_at > 0;

-- What was installed at the last good scan (core.Inventory). The next scan
-- tells from it whether a new finding is new on the machine or in the data.
CREATE TABLE machine_inventory (
    machine  INTEGER PRIMARY KEY REFERENCES machines(seq) ON DELETE CASCADE,
    sha256   TEXT NOT NULL,                            -- of the contents, so that the same is not written again
    contents BLOB NOT NULL                             -- gzip of the JSON
) STRICT;

CREATE TABLE machine_tags (
    machine INTEGER NOT NULL REFERENCES machines(seq) ON DELETE CASCADE,
    tag     TEXT NOT NULL COLLATE NOCASE,
    PRIMARY KEY (machine, tag)
) STRICT, WITHOUT ROWID;
CREATE INDEX machine_tags_tag ON machine_tags(tag, machine);

CREATE TABLE host_keys (
    id            TEXT PRIMARY KEY,
    machine_id    TEXT NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
    type          TEXT NOT NULL,
    key           BLOB NOT NULL,
    fingerprint   TEXT NOT NULL,
    state         TEXT NOT NULL CHECK (state IN ('pending', 'trusted', 'rejected')),
    first_seen_at INTEGER NOT NULL,
    last_seen_at  INTEGER NOT NULL,
    decided_by    TEXT NOT NULL DEFAULT '',
    decided_at    INTEGER NOT NULL DEFAULT 0,
    reason        TEXT NOT NULL DEFAULT '',
    compared_json TEXT NOT NULL DEFAULT '',            -- {"match", "by", "at"}: somebody compared the fingerprint
    UNIQUE (machine_id, fingerprint)
) STRICT;
CREATE INDEX host_keys_pending ON host_keys(first_seen_at, id) WHERE state = 'pending';

CREATE TABLE schedules (
    id           TEXT PRIMARY KEY,
    name         TEXT NOT NULL UNIQUE COLLATE NOCASE,
    all_machines INTEGER NOT NULL DEFAULT 0,
    tags_json    TEXT NOT NULL DEFAULT '[]',
    cadence_json TEXT NOT NULL,
    latest_json  TEXT NOT NULL DEFAULT '',             -- latest time to start another machine, '': no limit
    strict       INTEGER NOT NULL DEFAULT 0,
    enabled      INTEGER NOT NULL DEFAULT 1,
    next_run_at  INTEGER NOT NULL DEFAULT 0,
    last_run_at  INTEGER NOT NULL DEFAULT 0,
    last_scan_id TEXT REFERENCES scans(id) ON DELETE SET NULL,
    skipped_at   INTEGER NOT NULL DEFAULT 0,           -- the last run that was due and did not start
    skip_reason  TEXT NOT NULL DEFAULT '',
    created_by   TEXT NOT NULL,
    created_at   INTEGER NOT NULL,
    changed_by   TEXT NOT NULL DEFAULT '',             -- the last change by a person
    changed_at   INTEGER NOT NULL DEFAULT 0
) STRICT;
CREATE INDEX schedules_scan ON schedules(last_scan_id);

CREATE TABLE schedule_machines (
    schedule_id TEXT NOT NULL REFERENCES schedules(id) ON DELETE CASCADE,
    machine_id  TEXT NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
    PRIMARY KEY (schedule_id, machine_id)
) STRICT, WITHOUT ROWID;
CREATE INDEX schedule_machines_machine ON schedule_machines(machine_id);

CREATE TABLE scans (
    seq             INTEGER PRIMARY KEY,
    id              TEXT NOT NULL UNIQUE,
    kind            TEXT NOT NULL CHECK (kind IN ('scan', 'access')),
    trigger         TEXT NOT NULL CHECK (trigger IN ('manual', 'schedule', 'api')),
    requested_by    TEXT NOT NULL,
    scope_json      TEXT NOT NULL DEFAULT '{}',        -- core.ScanScope, what somebody asked for
    schedule_id     TEXT REFERENCES schedules(id) ON DELETE SET NULL,
    state           TEXT NOT NULL CHECK (state IN ('queued', 'running', 'completed', 'completed_with_errors', 'failed', 'cancelled', 'interrupted')),
    strict          INTEGER NOT NULL DEFAULT 0,
    content_version INTEGER NOT NULL DEFAULT 0,
    content_key_id  TEXT NOT NULL DEFAULT '',
    content_stale   INTEGER NOT NULL DEFAULT 0,
    counts_json     TEXT NOT NULL DEFAULT '{}',
    by_version      INTEGER NOT NULL DEFAULT 0,        -- of the exposed ones
    new_exposed     INTEGER NOT NULL DEFAULT 0,
    new_kev         INTEGER NOT NULL DEFAULT 0,
    findings_opened INTEGER NOT NULL DEFAULT 0,        -- those of its machines together
    findings_closed INTEGER NOT NULL DEFAULT 0,
    machines        INTEGER NOT NULL,
    machines_failed INTEGER NOT NULL DEFAULT 0,
    machines_skipped INTEGER NOT NULL DEFAULT 0,
    start_before    INTEGER NOT NULL DEFAULT 0,        -- 0: no limit
    error           TEXT NOT NULL DEFAULT '',
    created_at      INTEGER NOT NULL,
    started_at      INTEGER NOT NULL DEFAULT 0,
    finished_at     INTEGER NOT NULL DEFAULT 0,
    ended_by        TEXT NOT NULL DEFAULT '',          -- who cancelled it
    closed          INTEGER NOT NULL DEFAULT 0         -- 1 once the engine has done what follows after the last machine
) STRICT;
CREATE INDEX scans_created ON scans(created_at, id);
CREATE INDEX scans_not_closed ON scans(created_at, id) WHERE closed = 0;
CREATE INDEX scans_active ON scans(created_at, id) WHERE state IN ('queued', 'running');
CREATE INDEX scans_schedule ON scans(schedule_id, created_at);

-- The detections that a scan evaluated on a machine, with their digests. The
-- key is the SHA-256 of the contents: machines with the same platform and the
-- same content share one row.
CREATE TABLE detection_sets (
    sha256     TEXT PRIMARY KEY,
    detections INTEGER NOT NULL,
    contents   BLOB NOT NULL                           -- gzip of lines "id digest"
) STRICT;

CREATE TABLE scan_targets (
    scan_id       TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    position      INTEGER NOT NULL,                    -- the place on the page and in the report
    turn          INTEGER NOT NULL DEFAULT 0,          -- the place in the queue: core.QueueScan
    machine_id    TEXT REFERENCES machines(id) ON DELETE SET NULL,
    machine_name  TEXT NOT NULL,
    target        TEXT NOT NULL,
    kind          TEXT NOT NULL CHECK (kind IN ('scan', 'access')),   -- that of the scan
    state         TEXT NOT NULL CHECK (state IN ('queued', 'running', 'completed', 'failed', 'cancelled', 'interrupted', 'skipped')),
    mark          TEXT NOT NULL DEFAULT 'w',         -- core.Mark
    error         TEXT NOT NULL DEFAULT '',
    error_kind    TEXT NOT NULL DEFAULT '',
    access_level  TEXT NOT NULL DEFAULT '',
    facts_json    TEXT NOT NULL DEFAULT '[]',
    unknown_facts INTEGER NOT NULL DEFAULT 0,
    unknown_json  TEXT NOT NULL DEFAULT '[]',
    lost_json     TEXT NOT NULL DEFAULT '[]',
    evaluated     INTEGER NOT NULL DEFAULT 0,
    failed        INTEGER NOT NULL DEFAULT 0,
    without_probe INTEGER NOT NULL DEFAULT 0,
    evaluated_set TEXT REFERENCES detection_sets(sha256),
    counts_json   TEXT NOT NULL DEFAULT '{}',
    by_version    INTEGER NOT NULL DEFAULT 0,
    new_json      TEXT NOT NULL DEFAULT '{}',          -- core.NewFindings, for the notice at the end of the scan
    opened        INTEGER NOT NULL DEFAULT 0,          -- findings that this scan opened, or opened again
    closed        INTEGER NOT NULL DEFAULT 0,
    os            TEXT NOT NULL DEFAULT '',            -- as in machines, at that time
    before_json   TEXT NOT NULL DEFAULT 'null',        -- core.AccessBefore, for an access check
    version_state TEXT NOT NULL DEFAULT '',            -- core.VersionState
    containers_json TEXT NOT NULL DEFAULT '',          -- model.Containers, '' where nobody looked for any
    alert         TEXT NOT NULL DEFAULT '',            -- core.NoticeKind
    started_at    INTEGER NOT NULL DEFAULT 0,
    finished_at   INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (scan_id, position)
) STRICT, WITHOUT ROWID;
CREATE INDEX scan_targets_machine ON scan_targets(machine_id, scan_id);
-- The good scans of a machine: which was the last one, and which machines
-- were checked on a day of the past.
CREATE INDEX scan_targets_good ON scan_targets(machine_id, finished_at) WHERE state = 'completed' AND kind = 'scan';
CREATE INDEX scan_targets_set ON scan_targets(evaluated_set) WHERE evaluated_set IS NOT NULL;
CREATE INDEX scan_targets_queue ON scan_targets(scan_id, turn, position) WHERE state = 'queued';
-- A machine is in at most one running scan. The database holds the rule.
CREATE UNIQUE INDEX scan_targets_one_running ON scan_targets(machine_id) WHERE state = 'running';

CREATE TABLE scan_reports (
    scan_id TEXT PRIMARY KEY REFERENCES scans(id) ON DELETE CASCADE,
    report  BLOB NOT NULL                              -- gzip of the report JSON
) STRICT;

-- The values that repeat in findings. Text is looked for here and not in half
-- a million rows.
CREATE TABLE detections (
    seq   INTEGER PRIMARY KEY,
    id    TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL,                               -- that of the last scan
    text  TEXT NOT NULL DEFAULT '',                    -- what version data says about the flaw itself: core.ResultText as JSON
    also  TEXT NOT NULL DEFAULT ''                     -- further CVEs that the detection answers for, so that a search for one finds it
) STRICT;
CREATE TABLE packages (
    seq  INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE
) STRICT;
CREATE TABLE fixes (
    seq INTEGER PRIMARY KEY,
    fix TEXT NOT NULL UNIQUE                           -- core.StoredFix: kind|ecosystem|distro|release|package
) STRICT;

-- The installed binary packages behind an update on a machine, as a JSON list
-- of names. They make the command that installs it. Rows are only there for
-- updates that had an open finding at the last good scan.
CREATE TABLE fix_installed (
    fix      INTEGER NOT NULL REFERENCES fixes(seq),
    machine  INTEGER NOT NULL REFERENCES machines(seq) ON DELETE CASCADE,
    packages TEXT NOT NULL,
    PRIMARY KEY (fix, machine)
) STRICT, WITHOUT ROWID;
CREATE INDEX fix_installed_machine ON fix_installed(machine);

-- A result of the scanner about version data without what belongs to the flaw.
-- Every flaw of one package on one machine has the same one, and so have
-- machines that are alike. See results.go.
CREATE TABLE finding_shapes (
    seq    INTEGER PRIMARY KEY,
    sha256 TEXT NOT NULL UNIQUE,
    shape  TEXT NOT NULL                               -- model.Finding with "{id}" for the id
) STRICT;

-- What the history keeps before and after a change: core.FindingSnapshot as
-- JSON. The same few come up again and again.
CREATE TABLE snapshots (
    seq      INTEGER PRIMARY KEY,
    snapshot TEXT NOT NULL UNIQUE
) STRICT;

-- One row per machine and detection. There is no "accepted" here: a finding is
-- accepted while accepted_until is in the future.
CREATE TABLE findings (
    seq                INTEGER PRIMARY KEY,
    id                 TEXT NOT NULL,
    machine            INTEGER NOT NULL REFERENCES machines(seq) ON DELETE CASCADE,
    detection          INTEGER NOT NULL REFERENCES detections(seq),
    state              TEXT NOT NULL CHECK (state IN ('open', 'resolved', 'retired', 'removed')),
    verdict            TEXT NOT NULL,
    basis              TEXT NOT NULL,
    severity           TEXT NOT NULL,
    priority           TEXT NOT NULL,
    priority_rank      INTEGER NOT NULL,               -- model.Level.Rank
    urgency            INTEGER NOT NULL,               -- core.Urgency
    tier               TEXT NOT NULL,
    reviewed           INTEGER NOT NULL,
    kev                INTEGER NOT NULL,
    package            INTEGER NOT NULL REFERENCES packages(seq),
    installed_version  TEXT NOT NULL DEFAULT '',
    fixed_version      TEXT NOT NULL DEFAULT '',
    fix                INTEGER NOT NULL REFERENCES fixes(seq),
    missing_json       TEXT NOT NULL DEFAULT '',
    detection_sha256   TEXT NOT NULL DEFAULT '',
    first_seen_at      INTEGER NOT NULL,
    opened_at          INTEGER NOT NULL,               -- start of the current episode
    -- 0: the last good scan of the machine saw it. That is so for nearly every
    -- open finding, and a scan that says the same as before writes nothing.
    -- last_scan is then NULL.
    last_seen_at       INTEGER NOT NULL,
    last_scan          INTEGER,                        -- scans.seq. A scan is never deleted
    not_checked        INTEGER NOT NULL DEFAULT 0,
    not_checked_reason TEXT NOT NULL DEFAULT '',
    closed_at          INTEGER NOT NULL DEFAULT 0,
    resolution         TEXT NOT NULL DEFAULT '',
    reopened           INTEGER NOT NULL DEFAULT 0,
    accepted_until     INTEGER NOT NULL DEFAULT 0,     -- copy of the exception that covers it
    accepted_since     INTEGER NOT NULL DEFAULT 0,
    exception_id       TEXT REFERENCES exceptions(id),
    exception          INTEGER NOT NULL DEFAULT 0 CHECK (exception IN (0, 1, 2)),   -- its kind: 1 accepted risk, 2 false alarm
    origin             TEXT NOT NULL CHECK (origin IN ('detection', 'feed')),       -- a detection of its own, or a row of version data
    approved_by        TEXT NOT NULL DEFAULT '',       -- who approved the batch of rows
    work_state         TEXT NOT NULL DEFAULT 'none' CHECK (work_state IN ('none', 'in_progress', 'reported_fixed')),
    work_at            INTEGER NOT NULL DEFAULT 0,
    owner              TEXT NOT NULL DEFAULT '' COLLATE NOCASE,   -- '': that of the machine
    note               TEXT NOT NULL DEFAULT '',
    ticket_url         TEXT NOT NULL DEFAULT '',
    due_at             INTEGER NOT NULL DEFAULT 0,
    due_rule           TEXT NOT NULL DEFAULT '',       -- 'person': somebody set it
    due_days           INTEGER NOT NULL DEFAULT 0,
    shape              INTEGER NOT NULL DEFAULT 0,     -- finding_shapes.seq. 0: the result is in finding_results
    -- See facets.go. A generated column would do, but SQLite does not take an
    -- index with one for a covering index.
    facet              INTEGER NOT NULL,
    CHECK (facet = 72 * CASE verdict WHEN 'exposed' THEN CASE origin WHEN 'feed' THEN 4 ELSE 5 END WHEN 'potential' THEN 3 WHEN 'affected_exposure_unknown' THEN 2
        WHEN 'affected_not_exposed' THEN 1 ELSE 0 END + 12 * priority_rank + 6 * kev + 3 * reviewed + exception)
) STRICT;
CREATE UNIQUE INDEX findings_id ON findings(id);
CREATE UNIQUE INDEX findings_machine ON findings(machine, detection);
CREATE INDEX findings_shape ON findings(shape) WHERE shape > 0;
CREATE INDEX findings_exception ON findings(exception_id) WHERE exception_id IS NOT NULL;

-- Lists. findings_open and findings_closed hold every column that a filter
-- looks at, so that a filter which matches little reads the index and not the
-- rows. The rows of a page are fetched at the end.
--
-- There can be millions of open findings, because version data finds thousands
-- on one machine. findings_open has them in the order of urgency, so a page of
-- the usual list ends after fifty rows. The other orders and the filters that
-- match little have small indexes, most of them over few rows. The closed ones
-- have an index for each order that a list offers. Every order ends with seq.
CREATE INDEX findings_open ON findings(urgency, seq, facet, accepted_until, not_checked, machine, work_state, owner, due_at, fix, fixed_version, detection, package,
    first_seen_at, opened_at, last_seen_at, origin) WHERE state = 'open';
CREATE INDEX findings_open_first_seen ON findings(first_seen_at, seq, facet, accepted_until) WHERE state = 'open';
CREATE INDEX findings_open_due ON findings(due_at, seq, facet, accepted_until, machine, fix) WHERE state = 'open' AND due_at > 0;
CREATE INDEX findings_open_fix_due ON findings(fix, due_at, accepted_until, machine, facet) WHERE state = 'open' AND due_at > 0;
CREATE INDEX findings_open_covered ON findings(accepted_until) WHERE state = 'open' AND accepted_until > 0;
CREATE INDEX findings_open_owned ON findings(owner, machine, fix, detection, facet, urgency) WHERE state = 'open' AND owner != '';
CREATE INDEX findings_open_work ON findings(work_state, urgency) WHERE state = 'open' AND work_state != 'none';
CREATE INDEX findings_open_seen ON findings(last_seen_at, seq, facet, accepted_until) WHERE state = 'open' AND last_seen_at > 0;
CREATE INDEX findings_open_unchecked ON findings(machine, urgency) WHERE state = 'open' AND not_checked = 1;
CREATE INDEX findings_closed ON findings(closed_at, state, detection, package, machine, facet, fix, owner, not_checked, urgency, first_seen_at, opened_at, last_seen_at,
    origin, resolution, due_at) WHERE state IN ('resolved', 'retired');
CREATE INDEX findings_closed_urgency ON findings(urgency, seq, state, closed_at) WHERE state IN ('resolved', 'retired');
CREATE INDEX findings_closed_priority ON findings(priority_rank, seq, state, closed_at) WHERE state IN ('resolved', 'retired');
CREATE INDEX findings_closed_first_seen ON findings(first_seen_at, seq, state, closed_at) WHERE state IN ('resolved', 'retired');
CREATE INDEX findings_closed_last_seen ON findings(last_seen_at, seq, state, closed_at) WHERE state IN ('resolved', 'retired');
-- The findings of one group, the most urgent first.
CREATE INDEX findings_open_fix ON findings(fix, machine, urgency, seq, facet, accepted_until, detection, fixed_version) WHERE state = 'open';
CREATE INDEX findings_open_package ON findings(package, urgency, seq, facet, accepted_until) WHERE state = 'open';
CREATE INDEX findings_open_detection ON findings(detection, urgency, seq, facet, accepted_until, machine) WHERE state = 'open';
CREATE INDEX findings_open_machine ON findings(machine, urgency, seq, facet, accepted_until, detection) WHERE state = 'open';
CREATE INDEX findings_closed_machine ON findings(machine, detection, state, facet, urgency) WHERE state IN ('resolved', 'retired');
CREATE INDEX findings_closed_detection ON findings(detection, state) WHERE state IN ('resolved', 'retired');

-- How many open findings there are, by each group that a page shows. No page
-- may count millions of rows. n is never 0. The triggers below are the only
-- ones that write these tables, except for the findings of a machine that are
-- all new: these are added up once when all of them are there (findings_bulk).
CREATE TABLE open_by_machine (
    machine INTEGER NOT NULL,
    facet   INTEGER NOT NULL,
    urgency INTEGER NOT NULL,                          -- follows from facet
    n       INTEGER NOT NULL,
    PRIMARY KEY (machine, facet)
) STRICT, WITHOUT ROWID;
CREATE TABLE open_by_fix (
    fix     INTEGER NOT NULL,
    facet   INTEGER NOT NULL,
    urgency INTEGER NOT NULL,
    n       INTEGER NOT NULL,
    PRIMARY KEY (fix, facet)
) STRICT, WITHOUT ROWID;
CREATE TABLE open_by_detection (
    detection INTEGER NOT NULL,
    facet     INTEGER NOT NULL,
    urgency   INTEGER NOT NULL,
    n         INTEGER NOT NULL,
    PRIMARY KEY (detection, facet)
) STRICT, WITHOUT ROWID;
-- The finest one: for an update on some machines.
CREATE TABLE open_by_machine_fix (
    machine INTEGER NOT NULL,
    fix     INTEGER NOT NULL,
    facet   INTEGER NOT NULL,
    urgency INTEGER NOT NULL,
    n       INTEGER NOT NULL,
    PRIMARY KEY (machine, fix, facet)
) STRICT, WITHOUT ROWID;
CREATE INDEX open_by_machine_fix_fix ON open_by_machine_fix(fix, machine, facet, urgency, n);
-- What an update has to reach, and how many different flaws it ends.
CREATE TABLE open_fix_versions (
    fix           INTEGER NOT NULL,
    fixed_version TEXT NOT NULL,
    facet         INTEGER NOT NULL,
    urgency       INTEGER NOT NULL,
    n             INTEGER NOT NULL,
    PRIMARY KEY (fix, fixed_version, facet)
) STRICT, WITHOUT ROWID;
CREATE TABLE open_fix_detections (
    fix       INTEGER NOT NULL,
    detection INTEGER NOT NULL,
    facet     INTEGER NOT NULL,
    urgency   INTEGER NOT NULL,
    n         INTEGER NOT NULL,
    PRIMARY KEY (fix, detection, facet)
) STRICT, WITHOUT ROWID;
CREATE TABLE open_by_package (
    package INTEGER PRIMARY KEY,
    n       INTEGER NOT NULL
) STRICT;
-- 1 while the triggers for new findings and spans are off.
CREATE TABLE findings_bulk (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    active INTEGER NOT NULL
) STRICT;
INSERT INTO findings_bulk VALUES (1, 0);
CREATE TRIGGER findings_open_in AFTER INSERT ON findings WHEN NEW.state = 'open' AND (SELECT active FROM findings_bulk) = 0
BEGIN
    INSERT INTO open_by_machine VALUES (NEW.machine, NEW.facet, NEW.urgency, 1) ON CONFLICT DO UPDATE SET n = n + 1;
    INSERT INTO open_by_fix VALUES (NEW.fix, NEW.facet, NEW.urgency, 1) ON CONFLICT DO UPDATE SET n = n + 1;
    INSERT INTO open_by_detection VALUES (NEW.detection, NEW.facet, NEW.urgency, 1) ON CONFLICT DO UPDATE SET n = n + 1;
    INSERT INTO open_by_machine_fix VALUES (NEW.machine, NEW.fix, NEW.facet, NEW.urgency, 1) ON CONFLICT DO UPDATE SET n = n + 1;
    INSERT INTO open_fix_versions VALUES (NEW.fix, NEW.fixed_version, NEW.facet, NEW.urgency, 1) ON CONFLICT DO UPDATE SET n = n + 1;
    INSERT INTO open_fix_detections VALUES (NEW.fix, NEW.detection, NEW.facet, NEW.urgency, 1) ON CONFLICT DO UPDATE SET n = n + 1;
    INSERT INTO open_by_package VALUES (NEW.package, 1) ON CONFLICT DO UPDATE SET n = n + 1;
END;
CREATE TRIGGER findings_open_to AFTER UPDATE OF state, facet, fix, fixed_version, package ON findings WHEN NEW.state = 'open' AND (OLD.state != NEW.state OR OLD.facet != NEW.facet OR OLD.fix != NEW.fix OR OLD.fixed_version != NEW.fixed_version OR OLD.package != NEW.package)
BEGIN
    INSERT INTO open_by_machine VALUES (NEW.machine, NEW.facet, NEW.urgency, 1) ON CONFLICT DO UPDATE SET n = n + 1;
    INSERT INTO open_by_fix VALUES (NEW.fix, NEW.facet, NEW.urgency, 1) ON CONFLICT DO UPDATE SET n = n + 1;
    INSERT INTO open_by_detection VALUES (NEW.detection, NEW.facet, NEW.urgency, 1) ON CONFLICT DO UPDATE SET n = n + 1;
    INSERT INTO open_by_machine_fix VALUES (NEW.machine, NEW.fix, NEW.facet, NEW.urgency, 1) ON CONFLICT DO UPDATE SET n = n + 1;
    INSERT INTO open_fix_versions VALUES (NEW.fix, NEW.fixed_version, NEW.facet, NEW.urgency, 1) ON CONFLICT DO UPDATE SET n = n + 1;
    INSERT INTO open_fix_detections VALUES (NEW.fix, NEW.detection, NEW.facet, NEW.urgency, 1) ON CONFLICT DO UPDATE SET n = n + 1;
    INSERT INTO open_by_package VALUES (NEW.package, 1) ON CONFLICT DO UPDATE SET n = n + 1;
END;
CREATE TRIGGER findings_open_from AFTER UPDATE OF state, facet, fix, fixed_version, package ON findings WHEN OLD.state = 'open' AND (OLD.state != NEW.state OR OLD.facet != NEW.facet OR OLD.fix != NEW.fix OR OLD.fixed_version != NEW.fixed_version OR OLD.package != NEW.package)
BEGIN
    DELETE FROM open_by_machine WHERE machine = OLD.machine AND facet = OLD.facet AND n = 1;
    UPDATE open_by_machine SET n = n - 1 WHERE machine = OLD.machine AND facet = OLD.facet;
    DELETE FROM open_by_fix WHERE fix = OLD.fix AND facet = OLD.facet AND n = 1;
    UPDATE open_by_fix SET n = n - 1 WHERE fix = OLD.fix AND facet = OLD.facet;
    DELETE FROM open_by_detection WHERE detection = OLD.detection AND facet = OLD.facet AND n = 1;
    UPDATE open_by_detection SET n = n - 1 WHERE detection = OLD.detection AND facet = OLD.facet;
    DELETE FROM open_by_machine_fix WHERE machine = OLD.machine AND fix = OLD.fix AND facet = OLD.facet AND n = 1;
    UPDATE open_by_machine_fix SET n = n - 1 WHERE machine = OLD.machine AND fix = OLD.fix AND facet = OLD.facet;
    DELETE FROM open_fix_versions WHERE fix = OLD.fix AND fixed_version = OLD.fixed_version AND facet = OLD.facet AND n = 1;
    UPDATE open_fix_versions SET n = n - 1 WHERE fix = OLD.fix AND fixed_version = OLD.fixed_version AND facet = OLD.facet;
    DELETE FROM open_fix_detections WHERE fix = OLD.fix AND detection = OLD.detection AND facet = OLD.facet AND n = 1;
    UPDATE open_fix_detections SET n = n - 1 WHERE fix = OLD.fix AND detection = OLD.detection AND facet = OLD.facet;
    DELETE FROM open_by_package WHERE package = OLD.package AND n = 1;
    UPDATE open_by_package SET n = n - 1 WHERE package = OLD.package;
END;
CREATE TRIGGER findings_open_out AFTER DELETE ON findings WHEN OLD.state = 'open'
BEGIN
    DELETE FROM open_by_machine WHERE machine = OLD.machine AND facet = OLD.facet AND n = 1;
    UPDATE open_by_machine SET n = n - 1 WHERE machine = OLD.machine AND facet = OLD.facet;
    DELETE FROM open_by_fix WHERE fix = OLD.fix AND facet = OLD.facet AND n = 1;
    UPDATE open_by_fix SET n = n - 1 WHERE fix = OLD.fix AND facet = OLD.facet;
    DELETE FROM open_by_detection WHERE detection = OLD.detection AND facet = OLD.facet AND n = 1;
    UPDATE open_by_detection SET n = n - 1 WHERE detection = OLD.detection AND facet = OLD.facet;
    DELETE FROM open_by_machine_fix WHERE machine = OLD.machine AND fix = OLD.fix AND facet = OLD.facet AND n = 1;
    UPDATE open_by_machine_fix SET n = n - 1 WHERE machine = OLD.machine AND fix = OLD.fix AND facet = OLD.facet;
    DELETE FROM open_fix_versions WHERE fix = OLD.fix AND fixed_version = OLD.fixed_version AND facet = OLD.facet AND n = 1;
    UPDATE open_fix_versions SET n = n - 1 WHERE fix = OLD.fix AND fixed_version = OLD.fixed_version AND facet = OLD.facet;
    DELETE FROM open_fix_detections WHERE fix = OLD.fix AND detection = OLD.detection AND facet = OLD.facet AND n = 1;
    UPDATE open_fix_detections SET n = n - 1 WHERE fix = OLD.fix AND detection = OLD.detection AND facet = OLD.facet;
    DELETE FROM open_by_package WHERE package = OLD.package AND n = 1;
    UPDATE open_by_package SET n = n - 1 WHERE package = OLD.package;
END;
-- How many closed findings there are: in all, by machine and by detection.
-- Counting half a million rows for every page that shows a number takes too
-- long. The triggers below are the only ones that write these tables.
CREATE TABLE closed_in_all (
    state TEXT NOT NULL,
    facet INTEGER NOT NULL,
    n     INTEGER NOT NULL,
    PRIMARY KEY (state, facet)
) STRICT, WITHOUT ROWID;
CREATE TABLE closed_by_machine (
    machine INTEGER NOT NULL,
    state   TEXT NOT NULL,
    facet   INTEGER NOT NULL,
    urgency INTEGER NOT NULL,                          -- follows from facet
    n       INTEGER NOT NULL,
    PRIMARY KEY (machine, state, facet)
) STRICT, WITHOUT ROWID;
CREATE TABLE closed_by_detection (
    detection INTEGER NOT NULL,
    state     TEXT NOT NULL,
    facet     INTEGER NOT NULL,
    urgency   INTEGER NOT NULL,
    n         INTEGER NOT NULL,
    PRIMARY KEY (detection, state, facet)
) STRICT, WITHOUT ROWID;
CREATE TRIGGER findings_closed_in AFTER INSERT ON findings WHEN NEW.state IN ('resolved', 'retired')
BEGIN
    INSERT INTO closed_in_all VALUES (NEW.state, NEW.facet, 1) ON CONFLICT DO UPDATE SET n = n + 1;
    INSERT INTO closed_by_machine VALUES (NEW.machine, NEW.state, NEW.facet, NEW.urgency, 1) ON CONFLICT DO UPDATE SET n = n + 1;
    INSERT INTO closed_by_detection VALUES (NEW.detection, NEW.state, NEW.facet, NEW.urgency, 1) ON CONFLICT DO UPDATE SET n = n + 1;
END;
CREATE TRIGGER findings_closed_to AFTER UPDATE ON findings WHEN NEW.state IN ('resolved', 'retired') AND (OLD.state != NEW.state OR OLD.facet != NEW.facet)
BEGIN
    INSERT INTO closed_in_all VALUES (NEW.state, NEW.facet, 1) ON CONFLICT DO UPDATE SET n = n + 1;
    INSERT INTO closed_by_machine VALUES (NEW.machine, NEW.state, NEW.facet, NEW.urgency, 1) ON CONFLICT DO UPDATE SET n = n + 1;
    INSERT INTO closed_by_detection VALUES (NEW.detection, NEW.state, NEW.facet, NEW.urgency, 1) ON CONFLICT DO UPDATE SET n = n + 1;
END;
CREATE TRIGGER findings_closed_from AFTER UPDATE ON findings WHEN OLD.state IN ('resolved', 'retired') AND (OLD.state != NEW.state OR OLD.facet != NEW.facet)
BEGIN
    UPDATE closed_in_all SET n = n - 1 WHERE state = OLD.state AND facet = OLD.facet;
    DELETE FROM closed_in_all WHERE state = OLD.state AND facet = OLD.facet AND n = 0;
    UPDATE closed_by_machine SET n = n - 1 WHERE machine = OLD.machine AND state = OLD.state AND facet = OLD.facet;
    DELETE FROM closed_by_machine WHERE machine = OLD.machine AND state = OLD.state AND facet = OLD.facet AND n = 0;
    UPDATE closed_by_detection SET n = n - 1 WHERE detection = OLD.detection AND state = OLD.state AND facet = OLD.facet;
    DELETE FROM closed_by_detection WHERE detection = OLD.detection AND state = OLD.state AND facet = OLD.facet AND n = 0;
END;
CREATE TRIGGER findings_closed_out AFTER DELETE ON findings WHEN OLD.state IN ('resolved', 'retired')
BEGIN
    UPDATE closed_in_all SET n = n - 1 WHERE state = OLD.state AND facet = OLD.facet;
    DELETE FROM closed_in_all WHERE state = OLD.state AND facet = OLD.facet AND n = 0;
    UPDATE closed_by_machine SET n = n - 1 WHERE machine = OLD.machine AND state = OLD.state AND facet = OLD.facet;
    DELETE FROM closed_by_machine WHERE machine = OLD.machine AND state = OLD.state AND facet = OLD.facet AND n = 0;
    UPDATE closed_by_detection SET n = n - 1 WHERE detection = OLD.detection AND state = OLD.state AND facet = OLD.facet;
    DELETE FROM closed_by_detection WHERE detection = OLD.detection AND state = OLD.state AND facet = OLD.facet AND n = 0;
END;

CREATE TABLE finding_results (
    finding     INTEGER PRIMARY KEY REFERENCES findings(seq) ON DELETE CASCADE,
    result_json TEXT NOT NULL                          -- model.Finding, apart to keep findings narrow. Only where findings.shape is 0
) STRICT;

CREATE TABLE finding_events (
    seq             INTEGER PRIMARY KEY AUTOINCREMENT,
    finding         INTEGER NOT NULL REFERENCES findings(seq) ON DELETE CASCADE,
    at              INTEGER NOT NULL,
    kind            TEXT NOT NULL,
    cause           TEXT NOT NULL CHECK (cause IN ('machine', 'content', 'access', 'person', 'mode')),
    scan            INTEGER,                           -- scans.seq
    content_version INTEGER NOT NULL DEFAULT 0,
    by_actor        TEXT NOT NULL DEFAULT '',
    before          INTEGER REFERENCES snapshots(seq),   -- NULL for the first event of a finding
    after           INTEGER NOT NULL REFERENCES snapshots(seq),
    work_json       TEXT NOT NULL DEFAULT '',          -- {"before", "after"} for work and not_fixed
    reason          TEXT NOT NULL DEFAULT '',
    exposed_move    INTEGER NOT NULL DEFAULT 0         -- 1: the finding counts as exposed from here on, -1: not any more
) STRICT;
CREATE INDEX finding_events_finding ON finding_events(finding, seq);
CREATE INDEX finding_events_at ON finding_events(at, seq);
CREATE INDEX finding_events_exposed ON finding_events(at, seq) WHERE exposed_move != 0;
CREATE INDEX finding_events_scan ON finding_events(scan, seq, kind) WHERE scan IS NOT NULL;

-- Periods in which a finding was open and nothing about it changed. They
-- follow from the events (core.NextSpan) and can be computed again.
CREATE TABLE finding_spans (
    seq            INTEGER PRIMARY KEY,
    finding        INTEGER NOT NULL REFERENCES findings(seq) ON DELETE CASCADE,
    machine        INTEGER NOT NULL,                   -- that of the finding
    episode        INTEGER NOT NULL,
    episode_at     INTEGER NOT NULL,                   -- start of the episode
    cause          TEXT NOT NULL,                      -- why the episode began
    start_at       INTEGER NOT NULL,
    end_at         INTEGER NOT NULL,                   -- 253402300799999: it lasts
    verdict        TEXT NOT NULL,
    priority_rank  INTEGER NOT NULL,
    kev            INTEGER NOT NULL,
    accepted       INTEGER NOT NULL CHECK (accepted IN (0, 1, 2)),   -- 1 accepted risk, 2 false alarm
    origin         TEXT NOT NULL CHECK (origin IN ('detection', 'feed')),
    start_scan     INTEGER,
    end_scan       INTEGER,
    end_reason     TEXT NOT NULL DEFAULT '',
    -- What a trend counts. begins: 0 the episode went on, else 1 + 2 * cause +
    -- 1 when the finding came back. closing: 0 it lasts or goes on, 1 fixed, 2
    -- closed for another reason.
    begins         INTEGER NOT NULL,
    closing        INTEGER NOT NULL DEFAULT 0,
    start_day      INTEGER NOT NULL CHECK (start_day = start_at / 86400000),
    end_day        INTEGER NOT NULL CHECK (end_day = end_at / 86400000),
    -- As in findings, without reviewed.
    facet          INTEGER NOT NULL,
    CHECK (facet = 72 * CASE verdict WHEN 'exposed' THEN CASE origin WHEN 'feed' THEN 4 ELSE 5 END WHEN 'potential' THEN 3 WHEN 'affected_exposure_unknown' THEN 2
        WHEN 'affected_not_exposed' THEN 1 ELSE 0 END + 12 * priority_rank + 6 * kev + accepted),
    CHECK (end_at > start_at)
) STRICT;
CREATE INDEX finding_spans_finding ON finding_spans(finding, start_at);
-- A finding has at most one span that lasts.
CREATE UNIQUE INDEX finding_spans_last ON finding_spans(finding) WHERE end_at = 253402300799999;
-- The trend of some machines reads what began and what ended in a period, and
-- what lasts.
CREATE INDEX finding_spans_start ON finding_spans(machine, start_day, facet, begins);
CREATE INDEX finding_spans_end ON finding_spans(machine, end_day, facet, closing);
CREATE INDEX finding_spans_closed ON finding_spans(end_at, seq) WHERE closing > 0;

-- The same for all machines: how many spans began (side 0) and ended (side 1)
-- on a day. What lasts ends on the last day of the year 9999. The triggers
-- below are the only ones that write this table.
CREATE TABLE span_days (
    side  INTEGER NOT NULL,
    facet INTEGER NOT NULL,
    day   INTEGER NOT NULL,
    what  INTEGER NOT NULL,                            -- begins or closing
    n     INTEGER NOT NULL,
    PRIMARY KEY (side, facet, day, what)
) STRICT, WITHOUT ROWID;
CREATE TRIGGER finding_spans_in AFTER INSERT ON finding_spans WHEN (SELECT active FROM findings_bulk) = 0
BEGIN
    INSERT INTO span_days VALUES (0, NEW.facet, NEW.start_day, NEW.begins, 1) ON CONFLICT DO UPDATE SET n = n + 1;
    INSERT INTO span_days VALUES (1, NEW.facet, NEW.end_day, NEW.closing, 1) ON CONFLICT DO UPDATE SET n = n + 1;
END;
CREATE TRIGGER finding_spans_out AFTER DELETE ON finding_spans
BEGIN
    UPDATE span_days SET n = n - 1 WHERE side = 0 AND facet = OLD.facet AND day = OLD.start_day AND what = OLD.begins;
    DELETE FROM span_days WHERE side = 0 AND facet = OLD.facet AND day = OLD.start_day AND what = OLD.begins AND n = 0;
    UPDATE span_days SET n = n - 1 WHERE side = 1 AND facet = OLD.facet AND day = OLD.end_day AND what = OLD.closing;
    DELETE FROM span_days WHERE side = 1 AND facet = OLD.facet AND day = OLD.end_day AND what = OLD.closing AND n = 0;
END;
CREATE TRIGGER finding_spans_change AFTER UPDATE ON finding_spans WHEN OLD.start_day != NEW.start_day OR OLD.end_day != NEW.end_day OR OLD.facet != NEW.facet
    OR OLD.begins != NEW.begins OR OLD.closing != NEW.closing
BEGIN
    INSERT INTO span_days VALUES (0, NEW.facet, NEW.start_day, NEW.begins, 1) ON CONFLICT DO UPDATE SET n = n + 1;
    INSERT INTO span_days VALUES (1, NEW.facet, NEW.end_day, NEW.closing, 1) ON CONFLICT DO UPDATE SET n = n + 1;
    UPDATE span_days SET n = n - 1 WHERE side = 0 AND facet = OLD.facet AND day = OLD.start_day AND what = OLD.begins;
    DELETE FROM span_days WHERE side = 0 AND facet = OLD.facet AND day = OLD.start_day AND what = OLD.begins AND n = 0;
    UPDATE span_days SET n = n - 1 WHERE side = 1 AND facet = OLD.facet AND day = OLD.end_day AND what = OLD.closing;
    DELETE FROM span_days WHERE side = 1 AND facet = OLD.facet AND day = OLD.end_day AND what = OLD.closing AND n = 0;
END;

CREATE TABLE exceptions (
    id               TEXT PRIMARY KEY,
    kind             TEXT NOT NULL CHECK (kind IN ('accepted_risk', 'false_alarm')),
    scope            TEXT NOT NULL CHECK (scope IN ('finding', 'tag', 'all')),
    detection_id     TEXT NOT NULL,
    finding          INTEGER REFERENCES findings(seq) ON DELETE CASCADE,   -- for scope finding
    tag              TEXT NOT NULL DEFAULT '' COLLATE NOCASE,              -- for scope tag
    reason           TEXT NOT NULL,
    fault            TEXT NOT NULL DEFAULT '',         -- what is wrong, for a false alarm
    ticket_url       TEXT NOT NULL DEFAULT '',
    created_by       TEXT NOT NULL,
    created_at       INTEGER NOT NULL,
    expires_at       INTEGER NOT NULL,
    detection_sha256 TEXT NOT NULL DEFAULT '',
    exposed          INTEGER NOT NULL,                 -- the worst that the person saw
    max_priority     TEXT NOT NULL,
    ended_at         INTEGER NOT NULL DEFAULT 0,
    ended_by         TEXT NOT NULL DEFAULT '',
    end_reason       TEXT NOT NULL DEFAULT '',
    CHECK (length(trim(reason)) > 0),
    CHECK (expires_at > created_at),
    CHECK ((finding IS NOT NULL) = (scope = 'finding')),
    CHECK ((tag != '') = (scope = 'tag'))
) STRICT;
CREATE INDEX exceptions_finding ON exceptions(finding);
CREATE INDEX exceptions_created ON exceptions(created_at, id);
CREATE INDEX exceptions_detection ON exceptions(detection_id, created_at);
CREATE INDEX exceptions_in_force ON exceptions(expires_at) WHERE ended_at = 0;
CREATE UNIQUE INDEX exceptions_one_active ON exceptions(scope, detection_id, tag, coalesce(finding, 0)) WHERE ended_at = 0;

-- Which findings an exception covers and covered.
CREATE TABLE exception_findings (
    exception_id TEXT NOT NULL REFERENCES exceptions(id) ON DELETE CASCADE,
    finding      INTEGER NOT NULL REFERENCES findings(seq) ON DELETE CASCADE,
    since        INTEGER NOT NULL,
    until        INTEGER NOT NULL DEFAULT 0,           -- 0: covered now
    end_reason   TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (exception_id, finding)
) STRICT, WITHOUT ROWID;
CREATE INDEX exception_findings_finding ON exception_findings(finding);

CREATE TABLE exception_extensions (
    seq          INTEGER PRIMARY KEY,
    exception_id TEXT NOT NULL REFERENCES exceptions(id) ON DELETE CASCADE,
    at           INTEGER NOT NULL,
    by_actor     TEXT NOT NULL,
    reason       TEXT NOT NULL,
    from_at      INTEGER NOT NULL,
    to_at        INTEGER NOT NULL
) STRICT;
CREATE INDEX exception_extensions_exception ON exception_extensions(exception_id, seq);

-- Rules for target dates. A change is a new version. The old ones stay.
CREATE TABLE target_policies (
    version    INTEGER PRIMARY KEY AUTOINCREMENT,
    off        INTEGER NOT NULL,
    rules_json TEXT NOT NULL,
    valid_from INTEGER NOT NULL,
    set_by     TEXT NOT NULL
) STRICT;

CREATE TABLE saved_filters (
    id         TEXT PRIMARY KEY,
    name       TEXT NOT NULL COLLATE NOCASE,
    page       TEXT NOT NULL CHECK (page IN ('findings', 'fixes', 'machines')),
    query      TEXT NOT NULL,
    user_id    TEXT REFERENCES users(id) ON DELETE CASCADE,   -- a shared one goes to nobody when the user is deleted
    created_by TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    shared     INTEGER NOT NULL,
    dashboard  INTEGER NOT NULL,
    UNIQUE (user_id, page, name)
) STRICT;

CREATE TABLE reviews (
    id           TEXT PRIMARY KEY,
    detection_id TEXT NOT NULL,
    sha256       TEXT NOT NULL,                        -- of the file that was read
    written      TEXT NOT NULL DEFAULT '',             -- of the file with the name in it
    decision     TEXT NOT NULL CHECK (decision IN ('approved', 'rejected')),
    reviewer     TEXT NOT NULL,
    answers_json TEXT NOT NULL,
    comment      TEXT NOT NULL DEFAULT '',
    at           INTEGER NOT NULL
) STRICT;
CREATE INDEX reviews_at ON reviews(at, id);
CREATE INDEX reviews_detection ON reviews(detection_id, at, id);

-- The content that was in use, to explain why a number of findings moved.
CREATE TABLE content_versions (
    version      INTEGER PRIMARY KEY,
    activated_at INTEGER NOT NULL,
    generated_at INTEGER NOT NULL,
    expires_at   INTEGER NOT NULL,
    key_id       TEXT NOT NULL,
    detections   INTEGER NOT NULL,
    skipped      INTEGER NOT NULL,
    compared     INTEGER NOT NULL,
    added_json   TEXT NOT NULL,
    changed_json TEXT NOT NULL,
    removed_json TEXT NOT NULL,
    added        INTEGER NOT NULL,
    changed      INTEGER NOT NULL,
    removed      INTEGER NOT NULL,
    files        INTEGER NOT NULL DEFAULT 0,           -- files with version data, how many of them are new or
    files_changed INTEGER NOT NULL DEFAULT 0,          -- different, and the names of those that were taken out
    files_removed_json TEXT NOT NULL DEFAULT '[]',
    opened       INTEGER NOT NULL DEFAULT 0,
    retired      INTEGER NOT NULL DEFAULT 0
) STRICT;

-- The versions with which a detection came into use here and changed last. 0:
-- not known, or it never changed. A flaw that only version data has is not in
-- it.
CREATE TABLE detection_versions (
    detection_id TEXT PRIMARY KEY,
    first        INTEGER NOT NULL,
    changed      INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TABLE report_templates (
    id              TEXT PRIMARY KEY,
    name            TEXT NOT NULL UNIQUE COLLATE NOCASE,
    definition_json TEXT NOT NULL,
    created_by      TEXT NOT NULL,
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL
) STRICT;

CREATE TABLE brands (
    id            TEXT PRIMARY KEY,
    name          TEXT NOT NULL UNIQUE COLLATE NOCASE,
    settings_json TEXT NOT NULL,                       -- the lines of text, colour, tag
    logo_type     TEXT NOT NULL DEFAULT '' CHECK (logo_type IN ('', 'image/png', 'image/jpeg')),
    logo          BLOB,
    created_by    TEXT NOT NULL,
    created_at    INTEGER NOT NULL
) STRICT;

CREATE TABLE report_plans (
    id                TEXT PRIMARY KEY,
    name              TEXT NOT NULL UNIQUE COLLATE NOCASE,
    definition_json   TEXT NOT NULL,
    template_id       TEXT REFERENCES report_templates(id),   -- a template in use cannot be deleted
    cadence_json      TEXT NOT NULL DEFAULT '',        -- '': by hand, or after a schedule
    after_schedule_id TEXT REFERENCES schedules(id) ON DELETE SET NULL,
    destinations_json TEXT NOT NULL DEFAULT '[]',
    attach            INTEGER NOT NULL DEFAULT 0,
    only_changes      INTEGER NOT NULL DEFAULT 0,
    enabled           INTEGER NOT NULL DEFAULT 1,
    next_run_at       INTEGER NOT NULL DEFAULT 0,
    last_run_at       INTEGER NOT NULL DEFAULT 0,
    created_by        TEXT NOT NULL,
    created_at        INTEGER NOT NULL
) STRICT;
CREATE INDEX report_plans_template ON report_plans(template_id);
CREATE INDEX report_plans_schedule ON report_plans(after_schedule_id);

-- A report is its frozen data. Every file is made from it.
CREATE TABLE reports (
    id              TEXT PRIMARY KEY,
    definition_json TEXT NOT NULL,
    owner           TEXT NOT NULL DEFAULT '',
    plan_id         TEXT REFERENCES report_plans(id) ON DELETE SET NULL,
    requested_by    TEXT NOT NULL,
    trigger         TEXT NOT NULL CHECK (trigger IN ('manual', 'schedule', 'api')),
    state           TEXT NOT NULL CHECK (state IN ('queued', 'running', 'ready', 'failed')),
    step            INTEGER NOT NULL DEFAULT 0,        -- of core.ReportSteps, while it is being made or where it failed
    error           TEXT NOT NULL DEFAULT '',
    from_at         INTEGER NOT NULL DEFAULT 0,
    to_at           INTEGER NOT NULL DEFAULT 0,
    as_of           INTEGER NOT NULL DEFAULT 0,
    data_size       INTEGER NOT NULL DEFAULT 0,
    data_sha256     TEXT NOT NULL DEFAULT '',
    content_version INTEGER NOT NULL DEFAULT 0,
    created_at      INTEGER NOT NULL,
    finished_at     INTEGER NOT NULL DEFAULT 0,
    expires_at      INTEGER NOT NULL,
    keep            INTEGER NOT NULL DEFAULT 0,
    outline_json    TEXT NOT NULL DEFAULT ''           -- core.ReportOutline of a finished report
) STRICT;
CREATE INDEX reports_created ON reports(created_at, id);
CREATE INDEX reports_expires ON reports(expires_at);
CREATE INDEX reports_plan ON reports(plan_id);

CREATE TABLE report_documents (
    report_id TEXT PRIMARY KEY REFERENCES reports(id) ON DELETE CASCADE,
    document  BLOB NOT NULL                            -- gzip of the JSON, apart to keep reports narrow
) STRICT;

CREATE TABLE report_files (
    report_id  TEXT NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
    format     TEXT NOT NULL,
    name       TEXT NOT NULL,
    row_count  INTEGER NOT NULL,
    total_rows INTEGER NOT NULL,
    size       INTEGER NOT NULL,
    sha256     TEXT NOT NULL,
    renderer   TEXT NOT NULL,
    made_at    INTEGER NOT NULL,
    contents   BLOB NOT NULL,                          -- gzip of the file
    PRIMARY KEY (report_id, format)
) STRICT;

CREATE TABLE discoveries (
    id           TEXT PRIMARY KEY,
    network      TEXT NOT NULL,
    ports_json   TEXT NOT NULL,
    state        TEXT NOT NULL CHECK (state IN ('queued', 'running', 'completed', 'failed', 'cancelled', 'interrupted')),
    error        TEXT NOT NULL DEFAULT '',
    requested_by TEXT NOT NULL,
    total        INTEGER NOT NULL DEFAULT 0,
    done         INTEGER NOT NULL DEFAULT 0,
    found        INTEGER NOT NULL DEFAULT 0,
    new_hosts    INTEGER NOT NULL DEFAULT 0,           -- those that were not in the inventory then
    created_at   INTEGER NOT NULL,
    started_at   INTEGER NOT NULL DEFAULT 0,
    finished_at  INTEGER NOT NULL DEFAULT 0
) STRICT;
CREATE INDEX discoveries_created ON discoveries(created_at, id);

CREATE TABLE discovered_hosts (
    discovery_id TEXT NOT NULL REFERENCES discoveries(id) ON DELETE CASCADE,
    address_key  TEXT NOT NULL,                        -- 32 hex digits, sorts by address
    address      TEXT NOT NULL,
    name         TEXT NOT NULL DEFAULT '',
    ports_json   TEXT NOT NULL,
    machine_id   TEXT REFERENCES machines(id) ON DELETE SET NULL,
    seen_at      INTEGER NOT NULL,
    PRIMARY KEY (discovery_id, address_key)
) STRICT, WITHOUT ROWID;
CREATE INDEX discovered_hosts_machine ON discovered_hosts(machine_id);

CREATE TABLE destinations (
    id            TEXT PRIMARY KEY,
    name          TEXT NOT NULL UNIQUE COLLATE NOCASE,
    kind          TEXT NOT NULL CHECK (kind IN ('smtp', 'webhook')),
    settings_json TEXT NOT NULL,                       -- address, sender, recipients, user name
    events_json   TEXT NOT NULL,                       -- sent at once
    daily_json    TEXT NOT NULL,                       -- collected for the daily summary
    secret_sealed BLOB,
    enabled       INTEGER NOT NULL DEFAULT 1,
    created_by    TEXT NOT NULL,
    created_at    INTEGER NOT NULL
) STRICT;

CREATE TABLE deliveries (
    id              TEXT PRIMARY KEY,
    destination_id  TEXT NOT NULL REFERENCES destinations(id) ON DELETE CASCADE,
    event           TEXT NOT NULL,
    notice_json     TEXT NOT NULL,
    digest          INTEGER NOT NULL DEFAULT 0,        -- waits for the daily summary
    state           TEXT NOT NULL CHECK (state IN ('pending', 'delivered', 'failed')),
    attempts        INTEGER NOT NULL DEFAULT 0,
    next_attempt_at INTEGER NOT NULL DEFAULT 0,
    last_error      TEXT NOT NULL DEFAULT '',
    created_at      INTEGER NOT NULL,
    delivered_at    INTEGER NOT NULL DEFAULT 0
) STRICT;
CREATE INDEX deliveries_created ON deliveries(created_at, id);
CREATE INDEX deliveries_destination ON deliveries(destination_id, created_at, id);
CREATE INDEX deliveries_due ON deliveries(next_attempt_at) WHERE state = 'pending';

CREATE TABLE audit (
    seq          INTEGER PRIMARY KEY AUTOINCREMENT,
    at           INTEGER NOT NULL,
    actor_kind   TEXT NOT NULL,
    actor_id     TEXT NOT NULL,
    actor_name   TEXT NOT NULL,
    address      TEXT NOT NULL DEFAULT '',
    action       TEXT NOT NULL,
    object_kind  TEXT NOT NULL DEFAULT '',
    object_id    TEXT NOT NULL DEFAULT '',
    object_name  TEXT NOT NULL DEFAULT '',
    outcome      TEXT NOT NULL CHECK (outcome IN ('ok', 'denied', 'failed')),
    details_json TEXT NOT NULL DEFAULT ''
) STRICT;
CREATE INDEX audit_action ON audit(action, seq);
CREATE INDEX audit_actor ON audit(actor_id, seq);
CREATE INDEX audit_object ON audit(object_id, seq);
CREATE INDEX audit_at ON audit(at, seq);

-- The history and the audit log only grow. The database holds the rule, so a
-- mistake in the application cannot break it. The history of a finding goes
-- when its machine is purged, therefore only a change is refused there.
CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit
BEGIN SELECT RAISE(ABORT, 'the audit log cannot be changed'); END;
-- Entries can be deleted when they are older than audit_purge.before. It is 0
-- except inside the transaction that ends their retention time.
CREATE TABLE audit_purge (
    id     INTEGER PRIMARY KEY CHECK (id = 1),
    before INTEGER NOT NULL
) STRICT;
INSERT INTO audit_purge VALUES (1, 0);
CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit WHEN OLD.at >= (SELECT before FROM audit_purge)
BEGIN SELECT RAISE(ABORT, 'the audit log cannot be changed'); END;
CREATE TRIGGER finding_events_no_update BEFORE UPDATE ON finding_events
BEGIN SELECT RAISE(ABORT, 'the history of a finding cannot be changed'); END;
CREATE TRIGGER target_policies_no_update BEFORE UPDATE ON target_policies
BEGIN SELECT RAISE(ABORT, 'a version of the target policy cannot be changed'); END;
CREATE TRIGGER reviews_no_update BEFORE UPDATE ON reviews
BEGIN SELECT RAISE(ABORT, 'a review cannot be changed'); END;
CREATE TRIGGER reviews_no_delete BEFORE DELETE ON reviews
BEGIN SELECT RAISE(ABORT, 'a review cannot be changed'); END;

CREATE TABLE settings (
    key          TEXT PRIMARY KEY,
    value_json   TEXT NOT NULL DEFAULT '',
    value_sealed BLOB,
    updated_at   INTEGER NOT NULL,
    updated_by   TEXT NOT NULL
) STRICT;
