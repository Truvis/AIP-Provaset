-- What a machine does with the thing that a flaw is in, what it runs, and what is installed
-- there (docs/SPEC.md sections 5.4 and 5.5). The conventions are those of 0001_initial.sql.

-- The state of model.UseStates by its place, the most urgent first: 1 in use, 2 not known,
-- 3 every account can start it, 4 on the disk, 5 blocked, 6 not installed, 7 not built. A finding
-- of before this migration is not known until the next scan.
ALTER TABLE findings ADD COLUMN use INTEGER NOT NULL DEFAULT 2 CHECK (use BETWEEN 1 AND 7);
ALTER TABLE findings ADD COLUMN use_how TEXT NOT NULL DEFAULT '';  -- '': no scan has told yet
ALTER TABLE findings ADD COLUMN use_part TEXT NOT NULL DEFAULT '';

-- The index of 0007 for the findings whose answer is not in a table of numbers, now with the
-- use: everything that the answer follows from is in it.
DROP INDEX findings_open_read;
CREATE INDEX findings_open_read ON findings(fix, machine, detection, facet, accepted_until, urgency, owner, tier, reviewed, basis, missing_json, severity, use)
    WHERE state = 'open' AND (facet BETWEEN 72 AND 143 OR facet >= 360);

-- Three more of the tables of numbers. The first two are for the order of the things to fix on
-- some machines and on all, the third one for how many different flaws are in use anywhere.
CREATE TABLE open_use (
    machine INTEGER NOT NULL,
    fix     INTEGER NOT NULL,
    use     INTEGER NOT NULL,
    facet   INTEGER NOT NULL,
    urgency INTEGER NOT NULL,
    n       INTEGER NOT NULL,
    PRIMARY KEY (machine, fix, use, facet)
) STRICT, WITHOUT ROWID;
CREATE INDEX open_use_fix ON open_use(fix, use, facet, machine, urgency, n);
CREATE TABLE open_use_by_fix (
    fix     INTEGER NOT NULL,
    use     INTEGER NOT NULL,
    facet   INTEGER NOT NULL,
    urgency INTEGER NOT NULL,
    n       INTEGER NOT NULL,
    PRIMARY KEY (fix, use, facet)
) STRICT, WITHOUT ROWID;
CREATE TABLE open_use_flaws (
    fix       INTEGER NOT NULL,
    detection INTEGER NOT NULL,
    use       INTEGER NOT NULL,
    facet     INTEGER NOT NULL,
    urgency   INTEGER NOT NULL,
    n         INTEGER NOT NULL,
    PRIMARY KEY (fix, detection, use, facet)
) STRICT, WITHOUT ROWID;
INSERT INTO open_use SELECT machine, fix, use, facet, urgency, count(*) FROM findings WHERE state = 'open' GROUP BY 1, 2, 3, 4, 5;
INSERT INTO open_use_by_fix SELECT fix, use, facet, urgency, count(*) FROM findings WHERE state = 'open' GROUP BY 1, 2, 3, 4;
INSERT INTO open_use_flaws SELECT fix, detection, use, facet, urgency, count(*) FROM findings WHERE state = 'open' GROUP BY 1, 2, 3, 4, 5;
CREATE TRIGGER findings_use_in AFTER INSERT ON findings WHEN NEW.state = 'open' AND (SELECT active FROM findings_bulk) = 0
BEGIN
    INSERT INTO open_use VALUES (NEW.machine, NEW.fix, NEW.use, NEW.facet, NEW.urgency, 1) ON CONFLICT DO UPDATE SET n = n + 1;
    INSERT INTO open_use_by_fix VALUES (NEW.fix, NEW.use, NEW.facet, NEW.urgency, 1) ON CONFLICT DO UPDATE SET n = n + 1;
    INSERT INTO open_use_flaws VALUES (NEW.fix, NEW.detection, NEW.use, NEW.facet, NEW.urgency, 1) ON CONFLICT DO UPDATE SET n = n + 1;
END;
CREATE TRIGGER findings_use_to AFTER UPDATE OF state, facet, fix, use ON findings WHEN NEW.state = 'open' AND (OLD.state != NEW.state OR OLD.facet != NEW.facet OR OLD.fix != NEW.fix OR OLD.use != NEW.use) AND (SELECT active FROM findings_bulk) = 0
BEGIN
    INSERT INTO open_use VALUES (NEW.machine, NEW.fix, NEW.use, NEW.facet, NEW.urgency, 1) ON CONFLICT DO UPDATE SET n = n + 1;
    INSERT INTO open_use_by_fix VALUES (NEW.fix, NEW.use, NEW.facet, NEW.urgency, 1) ON CONFLICT DO UPDATE SET n = n + 1;
    INSERT INTO open_use_flaws VALUES (NEW.fix, NEW.detection, NEW.use, NEW.facet, NEW.urgency, 1) ON CONFLICT DO UPDATE SET n = n + 1;
END;
CREATE TRIGGER findings_use_from AFTER UPDATE OF state, facet, fix, use ON findings WHEN OLD.state = 'open' AND (OLD.state != NEW.state OR OLD.facet != NEW.facet OR OLD.fix != NEW.fix OR OLD.use != NEW.use) AND (SELECT active FROM findings_bulk) = 0
BEGIN
    DELETE FROM open_use WHERE machine = OLD.machine AND fix = OLD.fix AND use = OLD.use AND facet = OLD.facet AND n = 1;
    UPDATE open_use SET n = n - 1 WHERE machine = OLD.machine AND fix = OLD.fix AND use = OLD.use AND facet = OLD.facet;
    DELETE FROM open_use_by_fix WHERE fix = OLD.fix AND use = OLD.use AND facet = OLD.facet AND n = 1;
    UPDATE open_use_by_fix SET n = n - 1 WHERE fix = OLD.fix AND use = OLD.use AND facet = OLD.facet;
    DELETE FROM open_use_flaws WHERE fix = OLD.fix AND detection = OLD.detection AND use = OLD.use AND facet = OLD.facet AND n = 1;
    UPDATE open_use_flaws SET n = n - 1 WHERE fix = OLD.fix AND detection = OLD.detection AND use = OLD.use AND facet = OLD.facet;
END;
CREATE TRIGGER findings_use_out AFTER DELETE ON findings WHEN OLD.state = 'open'
BEGIN
    DELETE FROM open_use WHERE machine = OLD.machine AND fix = OLD.fix AND use = OLD.use AND facet = OLD.facet AND n = 1;
    UPDATE open_use SET n = n - 1 WHERE machine = OLD.machine AND fix = OLD.fix AND use = OLD.use AND facet = OLD.facet;
    DELETE FROM open_use_by_fix WHERE fix = OLD.fix AND use = OLD.use AND facet = OLD.facet AND n = 1;
    UPDATE open_use_by_fix SET n = n - 1 WHERE fix = OLD.fix AND use = OLD.use AND facet = OLD.facet;
    DELETE FROM open_use_flaws WHERE fix = OLD.fix AND detection = OLD.detection AND use = OLD.use AND facet = OLD.facet AND n = 1;
    UPDATE open_use_flaws SET n = n - 1 WHERE fix = OLD.fix AND detection = OLD.detection AND use = OLD.use AND facet = OLD.facet;
END;

-- What the last good scan saw of a machine: core.MachineContents without the time and the scan
-- as JSON, packed with gzip. A scan that sees the same again writes the first two alone.
CREATE TABLE machine_contents (
    machine  INTEGER PRIMARY KEY REFERENCES machines(seq) ON DELETE CASCADE,
    at       INTEGER NOT NULL,
    scan     TEXT NOT NULL,
    sha256   TEXT NOT NULL,
    contents BLOB NOT NULL
) STRICT;
-- What a scan saw otherwise than the one before: core.ContentsChanges as JSON, packed. The
-- newest core.MaxContentsScans of each machine stay.
CREATE TABLE machine_contents_changes (
    seq     INTEGER PRIMARY KEY,
    machine INTEGER NOT NULL REFERENCES machines(seq) ON DELETE CASCADE,
    at      INTEGER NOT NULL,
    changes BLOB NOT NULL
) STRICT;
CREATE INDEX machine_contents_changes_machine ON machine_contents_changes(machine, seq);
