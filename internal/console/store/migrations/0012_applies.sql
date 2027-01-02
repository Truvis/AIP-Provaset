-- Whether a flaw applies on a machine, and what decides it (docs/SPEC.md section 5.6). The
-- conventions are those of 0001_initial.sql.

-- The answer of model.Answers by its place, the most urgent first: 1 yes, 2 not checked, 3 only
-- if, 4 protected, 5 not in use. A finding of before this migration is not checked until the
-- next scan. takes has the ids of the conditions as core.PackTakes writes them. What was read
-- about each condition is in machine_contents.
ALTER TABLE findings ADD COLUMN answer INTEGER NOT NULL DEFAULT 2 CHECK (answer BETWEEN 1 AND 5);
ALTER TABLE findings ADD COLUMN answer_why TEXT NOT NULL DEFAULT '';  -- '': no scan has told yet
ALTER TABLE findings ADD COLUMN answer_takes TEXT NOT NULL DEFAULT '';

-- What a detection has found out in a scan of before, as it was called until now. Nothing of
-- before is called protected or not in use: that takes a scan that asks for it.
UPDATE findings SET answer = CASE verdict WHEN 'exposed' THEN 1 ELSE 3 END
    WHERE state = 'open' AND origin != 'feed' AND (verdict = 'exposed' AND missing_json = '' OR verdict = 'affected_not_exposed');

-- The findings whose rating is not in a table of numbers (0007): the answer is a column now.
DROP INDEX findings_open_read;
CREATE INDEX findings_open_read ON findings(fix, machine, detection, facet, accepted_until, urgency, owner, answer, severity)
    WHERE state = 'open' AND facet BETWEEN 72 AND 143;

-- The numbers of 0011 once more, with the answer: it decides the order of the things to fix.
DROP TRIGGER findings_use_in;
DROP TRIGGER findings_use_to;
DROP TRIGGER findings_use_from;
DROP TRIGGER findings_use_out;
DROP TABLE open_use;
DROP TABLE open_use_by_fix;
DROP TABLE open_use_flaws;
CREATE TABLE open_use (
    machine INTEGER NOT NULL,
    fix     INTEGER NOT NULL,
    use     INTEGER NOT NULL,
    answer  INTEGER NOT NULL,
    facet   INTEGER NOT NULL,
    urgency INTEGER NOT NULL,
    n       INTEGER NOT NULL,
    PRIMARY KEY (machine, fix, use, answer, facet)
) STRICT, WITHOUT ROWID;
CREATE INDEX open_use_fix ON open_use(fix, use, answer, facet, machine, urgency, n);
CREATE TABLE open_use_by_fix (
    fix     INTEGER NOT NULL,
    use     INTEGER NOT NULL,
    answer  INTEGER NOT NULL,
    facet   INTEGER NOT NULL,
    urgency INTEGER NOT NULL,
    n       INTEGER NOT NULL,
    PRIMARY KEY (fix, use, answer, facet)
) STRICT, WITHOUT ROWID;
CREATE TABLE open_use_flaws (
    fix       INTEGER NOT NULL,
    detection INTEGER NOT NULL,
    use       INTEGER NOT NULL,
    answer    INTEGER NOT NULL,
    facet     INTEGER NOT NULL,
    urgency   INTEGER NOT NULL,
    n         INTEGER NOT NULL,
    PRIMARY KEY (fix, detection, use, answer, facet)
) STRICT, WITHOUT ROWID;
INSERT INTO open_use SELECT machine, fix, use, answer, facet, urgency, count(*) FROM findings WHERE state = 'open' GROUP BY 1, 2, 3, 4, 5, 6;
INSERT INTO open_use_by_fix SELECT fix, use, answer, facet, urgency, count(*) FROM findings WHERE state = 'open' GROUP BY 1, 2, 3, 4, 5;
INSERT INTO open_use_flaws SELECT fix, detection, use, answer, facet, urgency, count(*) FROM findings WHERE state = 'open' GROUP BY 1, 2, 3, 4, 5, 6;
CREATE TRIGGER findings_use_in AFTER INSERT ON findings WHEN NEW.state = 'open' AND (SELECT active FROM findings_bulk) = 0
BEGIN
    INSERT INTO open_use VALUES (NEW.machine, NEW.fix, NEW.use, NEW.answer, NEW.facet, NEW.urgency, 1) ON CONFLICT DO UPDATE SET n = n + 1;
    INSERT INTO open_use_by_fix VALUES (NEW.fix, NEW.use, NEW.answer, NEW.facet, NEW.urgency, 1) ON CONFLICT DO UPDATE SET n = n + 1;
    INSERT INTO open_use_flaws VALUES (NEW.fix, NEW.detection, NEW.use, NEW.answer, NEW.facet, NEW.urgency, 1) ON CONFLICT DO UPDATE SET n = n + 1;
END;
CREATE TRIGGER findings_use_to AFTER UPDATE OF state, facet, fix, use, answer ON findings WHEN NEW.state = 'open' AND (OLD.state != NEW.state OR OLD.facet != NEW.facet OR OLD.fix != NEW.fix OR OLD.use != NEW.use OR OLD.answer != NEW.answer) AND (SELECT active FROM findings_bulk) = 0
BEGIN
    INSERT INTO open_use VALUES (NEW.machine, NEW.fix, NEW.use, NEW.answer, NEW.facet, NEW.urgency, 1) ON CONFLICT DO UPDATE SET n = n + 1;
    INSERT INTO open_use_by_fix VALUES (NEW.fix, NEW.use, NEW.answer, NEW.facet, NEW.urgency, 1) ON CONFLICT DO UPDATE SET n = n + 1;
    INSERT INTO open_use_flaws VALUES (NEW.fix, NEW.detection, NEW.use, NEW.answer, NEW.facet, NEW.urgency, 1) ON CONFLICT DO UPDATE SET n = n + 1;
END;
CREATE TRIGGER findings_use_from AFTER UPDATE OF state, facet, fix, use, answer ON findings WHEN OLD.state = 'open' AND (OLD.state != NEW.state OR OLD.facet != NEW.facet OR OLD.fix != NEW.fix OR OLD.use != NEW.use OR OLD.answer != NEW.answer) AND (SELECT active FROM findings_bulk) = 0
BEGIN
    DELETE FROM open_use WHERE machine = OLD.machine AND fix = OLD.fix AND use = OLD.use AND answer = OLD.answer AND facet = OLD.facet AND n = 1;
    UPDATE open_use SET n = n - 1 WHERE machine = OLD.machine AND fix = OLD.fix AND use = OLD.use AND answer = OLD.answer AND facet = OLD.facet;
    DELETE FROM open_use_by_fix WHERE fix = OLD.fix AND use = OLD.use AND answer = OLD.answer AND facet = OLD.facet AND n = 1;
    UPDATE open_use_by_fix SET n = n - 1 WHERE fix = OLD.fix AND use = OLD.use AND answer = OLD.answer AND facet = OLD.facet;
    DELETE FROM open_use_flaws WHERE fix = OLD.fix AND detection = OLD.detection AND use = OLD.use AND answer = OLD.answer AND facet = OLD.facet AND n = 1;
    UPDATE open_use_flaws SET n = n - 1 WHERE fix = OLD.fix AND detection = OLD.detection AND use = OLD.use AND answer = OLD.answer AND facet = OLD.facet;
END;
CREATE TRIGGER findings_use_out AFTER DELETE ON findings WHEN OLD.state = 'open'
BEGIN
    DELETE FROM open_use WHERE machine = OLD.machine AND fix = OLD.fix AND use = OLD.use AND answer = OLD.answer AND facet = OLD.facet AND n = 1;
    UPDATE open_use SET n = n - 1 WHERE machine = OLD.machine AND fix = OLD.fix AND use = OLD.use AND answer = OLD.answer AND facet = OLD.facet;
    DELETE FROM open_use_by_fix WHERE fix = OLD.fix AND use = OLD.use AND answer = OLD.answer AND facet = OLD.facet AND n = 1;
    UPDATE open_use_by_fix SET n = n - 1 WHERE fix = OLD.fix AND use = OLD.use AND answer = OLD.answer AND facet = OLD.facet;
    DELETE FROM open_use_flaws WHERE fix = OLD.fix AND detection = OLD.detection AND use = OLD.use AND answer = OLD.answer AND facet = OLD.facet AND n = 1;
    UPDATE open_use_flaws SET n = n - 1 WHERE fix = OLD.fix AND detection = OLD.detection AND use = OLD.use AND answer = OLD.answer AND facet = OLD.facet;
END;
