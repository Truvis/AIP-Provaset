-- The tables of docs/CONSOLE.md section 4.
--
-- Conventions
--   *_at        UTC, milliseconds since 1970. 0 means "not yet" or "never".
--   *_sealed    a secret as the vault encrypted it. Every such column is
--               listed in secrets.go, and a test compares both lists.
--   *_by        an actor as JSON (also requested_by, reviewer and by_actor): {"kind", "id", "name"}. The name is a copy,
--               so records keep it when the user is deleted. '' means nobody.
--   *_json      JSON of a type in internal/console/core or internal/model.
--   seq         insertion order, for paging. It never leaves the store
--               except inside an opaque cursor.
--   id          random, 130 bits. Never sequential.

CREATE TABLE users (
    id                  TEXT PRIMARY KEY,
    name                TEXT NOT NULL,
    name_key            TEXT NOT NULL UNIQUE,          -- lower case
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
    id                TEXT PRIMARY KEY,
    name              TEXT NOT NULL COLLATE NOCASE,
    kind              TEXT NOT NULL CHECK (kind IN ('ssh', 'web', 'rootfs')),
    target            TEXT NOT NULL UNIQUE,           -- canonical, so the same text is the same place
    credential_id     TEXT REFERENCES credentials(id),   -- a key in use cannot be deleted
    enabled           INTEGER NOT NULL DEFAULT 1,
    notes             TEXT NOT NULL DEFAULT '',
    host_key          TEXT NOT NULL DEFAULT 'none',    -- summary of host_keys, kept by the store
    access_checked_at INTEGER NOT NULL DEFAULT 0,
    access_json       TEXT NOT NULL DEFAULT '',
    last_scan_at      INTEGER NOT NULL DEFAULT 0,
    last_good_scan_at INTEGER NOT NULL DEFAULT 0,
    last_error        TEXT NOT NULL DEFAULT '',
    os                TEXT NOT NULL DEFAULT '',
    created_by        TEXT NOT NULL,
    created_at        INTEGER NOT NULL
) STRICT;
CREATE INDEX machines_name ON machines(name, id);
CREATE INDEX machines_credential ON machines(credential_id);

CREATE TABLE machine_tags (
    machine_id TEXT NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
    tag        TEXT NOT NULL COLLATE NOCASE,
    PRIMARY KEY (machine_id, tag)
) STRICT, WITHOUT ROWID;
CREATE INDEX machine_tags_tag ON machine_tags(tag, machine_id);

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
    UNIQUE (machine_id, fingerprint)
) STRICT;
CREATE INDEX host_keys_pending ON host_keys(first_seen_at, id) WHERE state = 'pending';

CREATE TABLE schedules (
    id           TEXT PRIMARY KEY,
    name         TEXT NOT NULL UNIQUE COLLATE NOCASE,
    tags_json    TEXT NOT NULL DEFAULT '[]',
    cadence_json TEXT NOT NULL,
    strict       INTEGER NOT NULL DEFAULT 0,
    enabled      INTEGER NOT NULL DEFAULT 1,
    next_run_at  INTEGER NOT NULL DEFAULT 0,
    last_run_at  INTEGER NOT NULL DEFAULT 0,
    last_scan_id TEXT REFERENCES scans(id) ON DELETE SET NULL,
    created_by   TEXT NOT NULL,
    created_at   INTEGER NOT NULL
) STRICT;
CREATE INDEX schedules_scan ON schedules(last_scan_id);

CREATE TABLE schedule_machines (
    schedule_id TEXT NOT NULL REFERENCES schedules(id) ON DELETE CASCADE,
    machine_id  TEXT NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
    PRIMARY KEY (schedule_id, machine_id)
) STRICT, WITHOUT ROWID;
CREATE INDEX schedule_machines_machine ON schedule_machines(machine_id);

CREATE TABLE scans (
    id              TEXT PRIMARY KEY,
    trigger         TEXT NOT NULL CHECK (trigger IN ('manual', 'schedule', 'api')),
    requested_by    TEXT NOT NULL,
    schedule_id     TEXT REFERENCES schedules(id) ON DELETE SET NULL,
    state           TEXT NOT NULL CHECK (state IN ('queued', 'running', 'completed', 'completed_with_errors', 'failed', 'cancelled', 'interrupted')),
    strict          INTEGER NOT NULL DEFAULT 0,
    content_version INTEGER NOT NULL DEFAULT 0,
    content_key_id  TEXT NOT NULL DEFAULT '',
    content_stale   INTEGER NOT NULL DEFAULT 0,
    counts_json     TEXT NOT NULL DEFAULT '{}',
    machines        INTEGER NOT NULL,
    machines_failed INTEGER NOT NULL DEFAULT 0,
    error           TEXT NOT NULL DEFAULT '',
    created_at      INTEGER NOT NULL,
    started_at      INTEGER NOT NULL DEFAULT 0,
    finished_at     INTEGER NOT NULL DEFAULT 0
) STRICT;
CREATE INDEX scans_created ON scans(created_at, id);
CREATE INDEX scans_active ON scans(created_at, id) WHERE state IN ('queued', 'running');
CREATE INDEX scans_schedule ON scans(schedule_id, created_at);

CREATE TABLE scan_targets (
    scan_id       TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    position      INTEGER NOT NULL,
    machine_id    TEXT REFERENCES machines(id) ON DELETE SET NULL,
    machine_name  TEXT NOT NULL,
    target        TEXT NOT NULL,
    state         TEXT NOT NULL CHECK (state IN ('queued', 'running', 'completed', 'failed', 'cancelled', 'interrupted')),
    phase         TEXT NOT NULL DEFAULT '',
    error         TEXT NOT NULL DEFAULT '',
    unknown_facts INTEGER NOT NULL DEFAULT 0,
    evaluated     INTEGER NOT NULL DEFAULT 0,
    not_evaluated INTEGER NOT NULL DEFAULT 0,
    counts_json   TEXT NOT NULL DEFAULT '{}',
    started_at    INTEGER NOT NULL DEFAULT 0,
    finished_at   INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (scan_id, position)
) STRICT, WITHOUT ROWID;
CREATE INDEX scan_targets_machine ON scan_targets(machine_id, scan_id);
CREATE INDEX scan_targets_queue ON scan_targets(scan_id, position) WHERE state = 'queued';
-- A machine is in at most one running scan. The database holds the rule.
CREATE UNIQUE INDEX scan_targets_one_running ON scan_targets(machine_id) WHERE state = 'running';

CREATE TABLE scan_reports (
    scan_id TEXT PRIMARY KEY REFERENCES scans(id) ON DELETE CASCADE,
    report  BLOB NOT NULL                              -- gzip of the report JSON
) STRICT;

CREATE TABLE findings (
    id                 TEXT PRIMARY KEY,
    machine_id         TEXT NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
    detection_id       TEXT NOT NULL,
    title              TEXT NOT NULL,
    state              TEXT NOT NULL CHECK (state IN ('open', 'resolved', 'retired')),
    verdict            TEXT NOT NULL,
    basis              TEXT NOT NULL,
    severity           TEXT NOT NULL,
    priority           TEXT NOT NULL,
    priority_rank      INTEGER NOT NULL,               -- model.Level.Rank
    urgency            INTEGER NOT NULL,               -- core.Urgency
    tier               TEXT NOT NULL,
    reviewed           INTEGER NOT NULL,
    kev                INTEGER NOT NULL,
    package            TEXT NOT NULL DEFAULT '',
    installed_version  TEXT NOT NULL DEFAULT '',
    fixed_version      TEXT NOT NULL DEFAULT '',
    first_seen_at      INTEGER NOT NULL,
    last_seen_at       INTEGER NOT NULL,
    last_scan_id       TEXT REFERENCES scans(id) ON DELETE SET NULL,
    not_checked        INTEGER NOT NULL DEFAULT 0,
    not_checked_reason TEXT NOT NULL DEFAULT '',
    resolved_at        INTEGER NOT NULL DEFAULT 0,
    resolution         TEXT NOT NULL DEFAULT '',
    retired_at         INTEGER NOT NULL DEFAULT 0,
    reopened           INTEGER NOT NULL DEFAULT 0,
    accepted_until     INTEGER NOT NULL DEFAULT 0,     -- copy of the exception in force
    UNIQUE (machine_id, detection_id)
) STRICT;
-- The orders of the list. Each ends in id, which makes a cursor exact.
CREATE INDEX findings_urgency ON findings(state, urgency, id);
CREATE INDEX findings_priority ON findings(state, priority_rank, id);
CREATE INDEX findings_first_seen ON findings(state, first_seen_at, id);
CREATE INDEX findings_last_seen ON findings(state, last_seen_at, id);
CREATE INDEX findings_state_detection ON findings(state, detection_id, id);
CREATE INDEX findings_detection ON findings(detection_id, id);
-- Covers the counts of the dashboard and of the filter bar.
CREATE INDEX findings_counts ON findings(state, verdict, priority, kev, reviewed, accepted_until);
CREATE INDEX findings_scan ON findings(last_scan_id);

CREATE TABLE finding_results (
    finding_id  TEXT PRIMARY KEY REFERENCES findings(id) ON DELETE CASCADE,
    result_json TEXT NOT NULL                          -- model.Finding, apart to keep findings narrow
) STRICT;

CREATE TABLE finding_events (
    seq        INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    at         INTEGER NOT NULL,
    kind       TEXT NOT NULL,
    scan_id    TEXT REFERENCES scans(id) ON DELETE SET NULL,
    by_actor   TEXT NOT NULL DEFAULT '',
    before_json TEXT NOT NULL DEFAULT '',
    after_json TEXT NOT NULL,
    reason     TEXT NOT NULL DEFAULT ''
) STRICT;
CREATE INDEX finding_events_finding ON finding_events(finding_id, seq);
CREATE INDEX finding_events_at ON finding_events(at, seq);
CREATE INDEX finding_events_scan ON finding_events(scan_id);

CREATE TABLE exceptions (
    id         TEXT PRIMARY KEY,
    finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    reason     TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    ended_at   INTEGER NOT NULL DEFAULT 0,
    ended_by   TEXT NOT NULL DEFAULT '',
    end_reason TEXT NOT NULL DEFAULT '',
    CHECK (length(trim(reason)) > 0),
    CHECK (expires_at > created_at)
) STRICT;
CREATE INDEX exceptions_finding ON exceptions(finding_id);
CREATE INDEX exceptions_created ON exceptions(created_at, id);
CREATE UNIQUE INDEX exceptions_one_active ON exceptions(finding_id) WHERE ended_at = 0;

CREATE TABLE reviews (
    id           TEXT PRIMARY KEY,
    detection_id TEXT NOT NULL,
    sha256       TEXT NOT NULL,
    decision     TEXT NOT NULL CHECK (decision IN ('approved', 'rejected')),
    reviewer     TEXT NOT NULL,
    answers_json TEXT NOT NULL,
    comment      TEXT NOT NULL DEFAULT '',
    at           INTEGER NOT NULL
) STRICT;
CREATE INDEX reviews_at ON reviews(at, id);
CREATE INDEX reviews_detection ON reviews(detection_id, at, id);

CREATE TABLE report_schedules (
    id                TEXT PRIMARY KEY,
    name              TEXT NOT NULL UNIQUE COLLATE NOCASE,
    definition_json   TEXT NOT NULL,
    cadence_json      TEXT NOT NULL DEFAULT '',        -- '': only run by hand
    destinations_json TEXT NOT NULL DEFAULT '[]',
    enabled           INTEGER NOT NULL DEFAULT 1,
    next_run_at       INTEGER NOT NULL DEFAULT 0,
    last_run_at       INTEGER NOT NULL DEFAULT 0,
    created_by        TEXT NOT NULL,
    created_at        INTEGER NOT NULL
) STRICT;

CREATE TABLE reports (
    id              TEXT PRIMARY KEY,
    definition_json TEXT NOT NULL,
    plan_id         TEXT REFERENCES report_schedules(id) ON DELETE SET NULL,
    requested_by    TEXT NOT NULL,
    state           TEXT NOT NULL CHECK (state IN ('queued', 'running', 'ready', 'failed')),
    error           TEXT NOT NULL DEFAULT '',
    size            INTEGER NOT NULL DEFAULT 0,
    sha256          TEXT NOT NULL DEFAULT '',
    content_version INTEGER NOT NULL DEFAULT 0,
    created_at      INTEGER NOT NULL,
    finished_at     INTEGER NOT NULL DEFAULT 0,
    expires_at      INTEGER NOT NULL
) STRICT;
CREATE INDEX reports_created ON reports(created_at, id);
CREATE INDEX reports_expires ON reports(expires_at);
CREATE INDEX reports_plan ON reports(plan_id);

CREATE TABLE report_files (
    report_id TEXT PRIMARY KEY REFERENCES reports(id) ON DELETE CASCADE,
    file      BLOB NOT NULL                            -- gzip of the file
) STRICT;

CREATE TABLE daily_stats (
    day      TEXT NOT NULL,                            -- UTC, YYYY-MM-DD
    verdict  TEXT NOT NULL,
    priority TEXT NOT NULL,
    open     INTEGER NOT NULL,
    accepted INTEGER NOT NULL,
    kev      INTEGER NOT NULL,
    PRIMARY KEY (day, verdict, priority)
) STRICT, WITHOUT ROWID;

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
    events_json   TEXT NOT NULL,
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
-- when its machine is deleted, therefore only a change is refused there.
CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit
BEGIN SELECT RAISE(ABORT, 'the audit log cannot be changed'); END;
CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit
BEGIN SELECT RAISE(ABORT, 'the audit log cannot be changed'); END;
CREATE TRIGGER finding_events_no_update BEFORE UPDATE OF finding_id, at, kind, by_actor, before_json, after_json, reason ON finding_events
BEGIN SELECT RAISE(ABORT, 'the history of a finding cannot be changed'); END;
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
