-- What the area Scans needs (design A). The conventions are those of 0001_initial.sql.

-- How much a scan asks of a machine: core.CareProfile, '' for normal.
ALTER TABLE scans ADD COLUMN care TEXT NOT NULL DEFAULT '' CHECK (care IN ('', 'careful', 'normal', 'thorough'));
ALTER TABLE schedules ADD COLUMN care TEXT NOT NULL DEFAULT '' CHECK (care IN ('', 'careful', 'normal', 'thorough'));

-- 1 for a scan whose changes are in scan_things. Nobody has counted those of before.
ALTER TABLE scans ADD COLUMN things_counted INTEGER NOT NULL DEFAULT 0;

-- How many machines were read and could be compared with the content (core.VersionState.Blind).
ALTER TABLE scans ADD COLUMN machines_compared INTEGER NOT NULL DEFAULT 0;
UPDATE scans SET machines_compared = (SELECT count(*) FROM scan_targets t WHERE t.scan_id = scans.id AND t.state = 'completed' AND t.version_state NOT IN ('none', 'unread', 'undecided')) WHERE kind = 'scan';

-- core.TargetThings: what the machine had to fix when the scan was done with it, '' when
-- nobody has counted that.
ALTER TABLE scan_targets ADD COLUMN things_json TEXT NOT NULL DEFAULT '';

-- The things to fix that a scan has found on a machine that had nothing of them, and those
-- of which it has closed the last finding there (core.ScanThing).
CREATE TABLE scan_things (
    scan      INTEGER NOT NULL REFERENCES scans(seq) ON DELETE CASCADE,
    gone      INTEGER NOT NULL CHECK (gone IN (0, 1)),
    thing     INTEGER NOT NULL REFERENCES fixes(seq),    -- core.Fix.Thing
    machine   INTEGER NOT NULL REFERENCES machines(seq) ON DELETE CASCADE,
    kind      TEXT NOT NULL,                             -- core.FixKind on this machine
    waits     INTEGER NOT NULL CHECK (waits IN (0, 1)),  -- 1 when nobody can do anything before the maker has
    detection INTEGER NOT NULL REFERENCES detections(seq),
    level     INTEGER NOT NULL,                          -- model.Level.Rank of the rating
    attacked  INTEGER NOT NULL,
    version   TEXT NOT NULL DEFAULT '',
    cause     TEXT NOT NULL,
    PRIMARY KEY (scan, gone, waits, thing, machine)
) STRICT, WITHOUT ROWID;
CREATE INDEX scan_things_machine ON scan_things(machine);
