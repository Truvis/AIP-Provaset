-- Work, activity and appearance: docs/CONSOLE_NEXT.md N2, N6, N7, N9, N12 and
-- N15. The conventions are those of 0001_initial.sql.

-- A saved filter can belong to the new pages too. SQLite cannot change a CHECK,
-- so the table is made again with what is in it.
CREATE TABLE saved_filters_next (
    id         TEXT PRIMARY KEY,
    name       TEXT NOT NULL COLLATE NOCASE,
    page       TEXT NOT NULL CHECK (page IN ('findings', 'fixes', 'machines', 'activity', 'scans', 'logs', 'tasks')),
    query      TEXT NOT NULL,
    user_id    TEXT REFERENCES users(id) ON DELETE CASCADE,   -- a shared one goes to nobody when the user is deleted
    created_by TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    shared     INTEGER NOT NULL,
    dashboard  INTEGER NOT NULL,
    UNIQUE (user_id, page, name)
) STRICT;
INSERT INTO saved_filters_next (id, name, page, query, user_id, created_by, created_at, shared, dashboard)
    SELECT id, name, page, query, user_id, created_by, created_at, shared, dashboard FROM saved_filters;
DROP TABLE saved_filters;
ALTER TABLE saved_filters_next RENAME TO saved_filters;

-- What one user has chosen for the pages, and when the user was here.
CREATE TABLE user_settings (
    user_id         TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    appearance_json TEXT NOT NULL DEFAULT '',          -- core.Appearance
    seen_at         INTEGER NOT NULL DEFAULT 0,        -- the last request
    before_at       INTEGER NOT NULL DEFAULT 0         -- the last request of the visit before this one
) STRICT;

CREATE TABLE teams (
    seq            INTEGER PRIMARY KEY,
    id             TEXT NOT NULL UNIQUE,
    name           TEXT NOT NULL UNIQUE COLLATE NOCASE,
    handle         TEXT NOT NULL UNIQUE,               -- the word for a mention
    destination_id TEXT REFERENCES destinations(id) ON DELETE SET NULL,
    created_by     TEXT NOT NULL,
    created_at     INTEGER NOT NULL
) STRICT;
CREATE TABLE team_members (
    team    INTEGER NOT NULL REFERENCES teams(seq) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    PRIMARY KEY (team, user_id)
) STRICT, WITHOUT ROWID;
CREATE INDEX team_members_user ON team_members(user_id);
-- The texts in machines.owner and the tags that mean a team. Each means one.
CREATE TABLE team_owners (
    owner TEXT PRIMARY KEY COLLATE NOCASE,
    team  INTEGER NOT NULL REFERENCES teams(seq) ON DELETE CASCADE,
    place INTEGER NOT NULL
) STRICT, WITHOUT ROWID;
CREATE INDEX team_owners_team ON team_owners(team, place);
CREATE TABLE team_tags (
    tag   TEXT PRIMARY KEY COLLATE NOCASE,
    team  INTEGER NOT NULL REFERENCES teams(seq) ON DELETE CASCADE,
    place INTEGER NOT NULL
) STRICT, WITHOUT ROWID;
CREATE INDEX team_tags_team ON team_tags(team, place);
-- The team of a machine: its owner counts before its tags. Among several tags
-- the first one by name decides.
CREATE VIEW machine_teams AS
    SELECT m.seq AS machine, coalesce((SELECT o.team FROM team_owners o WHERE o.owner = m.owner AND m.owner != ''),
        (SELECT t.team FROM machine_tags x JOIN team_tags t ON t.tag = x.tag WHERE x.machine = m.seq ORDER BY x.tag LIMIT 1)) AS team
    FROM machines m WHERE m.removed_at = 0;

-- One update, or one setting, for a set of machines. What is left of it is
-- counted from the findings each time. Only the end of a task is stored.
CREATE TABLE tasks (
    seq           INTEGER PRIMARY KEY,
    id            TEXT NOT NULL UNIQUE,
    title         TEXT NOT NULL,
    kind          TEXT NOT NULL CHECK (kind IN ('update', 'setting')),
    fix           INTEGER NOT NULL REFERENCES fixes(seq),
    detection     INTEGER REFERENCES detections(seq),  -- for a setting
    version       TEXT NOT NULL DEFAULT '',            -- what the update has to reach
    place         TEXT NOT NULL CHECK (place IN ('todo', 'in_progress', 'waiting', 'done', 'gone', 'cancelled')),
    place_at      INTEGER NOT NULL,
    user_id       TEXT REFERENCES users(id) ON DELETE SET NULL,
    team          INTEGER REFERENCES teams(seq) ON DELETE SET NULL,
    due_at        INTEGER NOT NULL DEFAULT 0,          -- 0: the earliest date of its findings
    rule_due_at   INTEGER NOT NULL DEFAULT 0,          -- the earliest one that the policy gave
    ticket_url    TEXT NOT NULL DEFAULT '',
    created_by    TEXT NOT NULL,
    created_at    INTEGER NOT NULL,
    reported_at   INTEGER NOT NULL DEFAULT 0,
    reported_by   TEXT NOT NULL DEFAULT '',
    not_fixed_at  INTEGER NOT NULL DEFAULT 0,          -- the scan that still found it
    ended_at      INTEGER NOT NULL DEFAULT 0,
    ended_by      TEXT NOT NULL DEFAULT '',
    end_reason    TEXT NOT NULL DEFAULT '',
    end_scan      INTEGER,                             -- scans.seq
    CHECK ((ended_at > 0) = (place IN ('done', 'gone', 'cancelled'))),
    CHECK ((detection IS NOT NULL) = (kind = 'setting')),
    CHECK (user_id IS NULL OR team IS NULL),
    -- Only a scan makes a task done (N9). A change by hand has no scan.
    CHECK (place != 'done' OR end_scan IS NOT NULL)
) STRICT;
CREATE INDEX tasks_open ON tasks(fix) WHERE ended_at = 0;
CREATE INDEX tasks_ended ON tasks(ended_at) WHERE ended_at > 0;
CREATE INDEX tasks_user ON tasks(user_id) WHERE user_id IS NOT NULL;
CREATE INDEX tasks_team ON tasks(team) WHERE team IS NOT NULL;
CREATE TABLE task_machines (
    task      INTEGER NOT NULL REFERENCES tasks(seq) ON DELETE CASCADE,
    machine   INTEGER NOT NULL REFERENCES machines(seq) ON DELETE CASCADE,
    proven_at INTEGER NOT NULL DEFAULT 0,
    scan      INTEGER,                                 -- scans.seq of the proof
    PRIMARY KEY (task, machine)
) STRICT, WITHOUT ROWID;
CREATE INDEX task_machines_machine ON task_machines(machine);
CREATE TABLE task_events (
    seq       INTEGER PRIMARY KEY AUTOINCREMENT,
    task      INTEGER NOT NULL REFERENCES tasks(seq) ON DELETE CASCADE,
    at        INTEGER NOT NULL,
    kind      TEXT NOT NULL,
    by_actor  TEXT NOT NULL DEFAULT '',
    scan      INTEGER,
    machine   INTEGER REFERENCES machines(seq) ON DELETE CASCADE,
    n         INTEGER NOT NULL DEFAULT 0,
    was       TEXT NOT NULL DEFAULT '',
    now       TEXT NOT NULL DEFAULT '',
    reason    TEXT NOT NULL DEFAULT ''
) STRICT;
CREATE INDEX task_events_task ON task_events(task, seq);
CREATE INDEX task_events_at ON task_events(at, seq);
CREATE INDEX task_events_machine ON task_events(machine) WHERE machine IS NOT NULL;
CREATE TRIGGER task_events_no_update BEFORE UPDATE ON task_events
BEGIN SELECT RAISE(ABORT, 'the history of a task cannot be changed'); END;

-- Comments on one of four things. A comment goes with what it is about.
CREATE TABLE comments (
    seq          INTEGER PRIMARY KEY AUTOINCREMENT,
    id           TEXT NOT NULL UNIQUE,
    finding      INTEGER REFERENCES findings(seq) ON DELETE CASCADE,
    task         INTEGER REFERENCES tasks(seq) ON DELETE CASCADE,
    exception_id TEXT REFERENCES exceptions(id) ON DELETE CASCADE,
    machine      INTEGER REFERENCES machines(seq) ON DELETE CASCADE,
    at           INTEGER NOT NULL,
    by_actor     TEXT NOT NULL,
    user_id      TEXT REFERENCES users(id) ON DELETE SET NULL,
    text         TEXT NOT NULL,
    edited_at    INTEGER NOT NULL DEFAULT 0,
    removed_at   INTEGER NOT NULL DEFAULT 0,           -- the text is gone then, and the mark stays
    removed_by   TEXT NOT NULL DEFAULT '',
    CHECK ((finding IS NOT NULL) + (task IS NOT NULL) + (exception_id IS NOT NULL) + (machine IS NOT NULL) = 1),
    CHECK ((removed_at > 0) = (text = ''))
) STRICT;
CREATE INDEX comments_finding ON comments(finding, seq) WHERE finding IS NOT NULL;
CREATE INDEX comments_task ON comments(task, seq) WHERE task IS NOT NULL;
CREATE INDEX comments_exception ON comments(exception_id, seq) WHERE exception_id IS NOT NULL;
CREATE INDEX comments_machine ON comments(machine, seq) WHERE machine IS NOT NULL;
CREATE INDEX comments_at ON comments(at, seq);
-- A comment goes with its machine and never alone. A task is never deleted.
CREATE TRIGGER comments_no_delete BEFORE DELETE ON comments WHEN OLD.task IS NOT NULL
BEGIN SELECT RAISE(ABORT, 'a comment cannot be deleted'); END;
CREATE TRIGGER comments_only_text BEFORE UPDATE OF id, finding, task, exception_id, machine, at, by_actor ON comments
BEGIN SELECT RAISE(ABORT, 'only the text of a comment can be changed'); END;

CREATE TABLE requests (
    id          TEXT PRIMARY KEY,
    kind        TEXT NOT NULL CHECK (kind IN ('date', 'owner', 'accept')),
    team        INTEGER REFERENCES teams(seq) ON DELETE SET NULL,
    owner       TEXT NOT NULL DEFAULT '' COLLATE NOCASE,
    task        INTEGER REFERENCES tasks(seq) ON DELETE CASCADE,
    fix_key     TEXT NOT NULL DEFAULT '',
    about       TEXT NOT NULL DEFAULT '',
    text        TEXT NOT NULL DEFAULT '',
    by_actor    TEXT NOT NULL,
    user_id     TEXT REFERENCES users(id) ON DELETE SET NULL,
    at          INTEGER NOT NULL,
    answered_at INTEGER NOT NULL DEFAULT 0,
    answered_by TEXT NOT NULL DEFAULT '',
    answer_date INTEGER NOT NULL DEFAULT 0,
    answer      TEXT NOT NULL DEFAULT '',
    until       INTEGER NOT NULL DEFAULT 0          -- the end that somebody wants for an accepted risk
) STRICT;
CREATE INDEX requests_open ON requests(at) WHERE answered_at = 0;
CREATE INDEX requests_answered ON requests(answered_at) WHERE answered_at > 0;

-- What somebody wants to hear about. object is an id, or the id of a flaw.
CREATE TABLE watches (
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind    TEXT NOT NULL CHECK (kind IN ('finding', 'task', 'exception', 'machine', 'cve', 'view')),
    object  TEXT NOT NULL,
    since   INTEGER NOT NULL,
    auto    INTEGER NOT NULL DEFAULT 0,
    last    INTEGER NOT NULL DEFAULT 0,                -- matches of a view at the last look
    PRIMARY KEY (user_id, kind, object)
) STRICT, WITHOUT ROWID;
CREATE INDEX watches_object ON watches(kind, object);

-- The page "For me". The words of a comment or a question stay where they are,
-- so what an admin took out is gone here too.
CREATE TABLE inbox (
    seq        INTEGER PRIMARY KEY AUTOINCREMENT,
    id         TEXT NOT NULL UNIQUE,
    user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    at         INTEGER NOT NULL,
    kind       TEXT NOT NULL,
    on_kind    TEXT NOT NULL DEFAULT '',
    object     TEXT NOT NULL DEFAULT '',
    by_actor   TEXT NOT NULL DEFAULT '',
    comment_id TEXT REFERENCES comments(id) ON DELETE CASCADE,
    request_id TEXT REFERENCES requests(id) ON DELETE CASCADE,
    scan       INTEGER,
    n          INTEGER NOT NULL DEFAULT 0,
    once       TEXT,                                   -- items with the same one become one
    read_at    INTEGER NOT NULL DEFAULT 0,
    UNIQUE (user_id, once)
) STRICT;
CREATE INDEX inbox_user ON inbox(user_id, seq);
CREATE INDEX inbox_unread ON inbox(user_id) WHERE read_at = 0;
CREATE INDEX inbox_read ON inbox(read_at) WHERE read_at > 0;
CREATE INDEX inbox_comment ON inbox(comment_id) WHERE comment_id IS NOT NULL;
CREATE INDEX inbox_request ON inbox(request_id) WHERE request_id IS NOT NULL;

-- The saved filters that a user has pinned to the navigation. standard is the
-- name of one that every user has.
CREATE TABLE pins (
    user_id   TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    place     INTEGER NOT NULL,
    filter_id TEXT REFERENCES saved_filters(id) ON DELETE CASCADE,
    standard  TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (user_id, place),
    CHECK ((filter_id IS NOT NULL) + (standard != '') = 1)
) STRICT, WITHOUT ROWID;
CREATE INDEX pins_filter ON pins(filter_id) WHERE filter_id IS NOT NULL;

-- Screens on a wall. The key of one can read that screen and nothing else.
CREATE TABLE walls (
    id             TEXT PRIMARY KEY,
    name           TEXT NOT NULL UNIQUE COLLATE NOCASE,
    hash           BLOB NOT NULL UNIQUE,
    prefix         TEXT NOT NULL,
    settings_json  TEXT NOT NULL,
    created_by     TEXT NOT NULL,
    created_at     INTEGER NOT NULL,
    expires_at     INTEGER NOT NULL,
    revoked_at     INTEGER NOT NULL DEFAULT 0,
    last_used_at   INTEGER NOT NULL DEFAULT 0,
    last_used_from TEXT NOT NULL DEFAULT ''
) STRICT;

-- Links of the organisation to reports, tickets and playbooks of its own.
CREATE TABLE intel_links (
    seq         INTEGER PRIMARY KEY,
    id          TEXT NOT NULL UNIQUE,
    target_kind TEXT NOT NULL CHECK (target_kind IN ('cve', 'product', 'technique', 'tag')),
    target      TEXT NOT NULL COLLATE NOCASE,
    kind        TEXT NOT NULL,
    title       TEXT NOT NULL,
    url         TEXT NOT NULL,
    day         INTEGER NOT NULL DEFAULT 0,
    owner       TEXT NOT NULL DEFAULT '',
    handling    TEXT NOT NULL DEFAULT '',
    summary     TEXT NOT NULL DEFAULT '',
    review_by   INTEGER NOT NULL DEFAULT 0,
    external_id TEXT NOT NULL DEFAULT '',
    created_by  TEXT NOT NULL,
    created_at  INTEGER NOT NULL,
    changed_by  TEXT NOT NULL DEFAULT '',
    changed_at  INTEGER NOT NULL DEFAULT 0
) STRICT;
CREATE INDEX intel_links_target ON intel_links(target_kind, target);
CREATE UNIQUE INDEX intel_links_external ON intel_links(external_id, target_kind, target) WHERE external_id != '';

-- The time line reads what people did without the thousands of rows of a scan.
CREATE INDEX finding_events_person ON finding_events(at, seq) WHERE scan IS NULL AND NOT (kind = 'work' AND reason = 'task');
CREATE INDEX scans_finished ON scans(finished_at) WHERE finished_at > 0;
CREATE INDEX scan_targets_news ON scan_targets(finished_at) WHERE alert != '' OR new_json != '{"exposed":0,"known_exploited":0}';
CREATE INDEX reports_finished ON reports(finished_at) WHERE finished_at > 0;
CREATE INDEX discoveries_finished ON discoveries(finished_at) WHERE finished_at > 0;
CREATE INDEX content_versions_activated ON content_versions(activated_at);
