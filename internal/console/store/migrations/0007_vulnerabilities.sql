-- What the area Vulnerabilities needs (design A). The conventions are those of
-- 0001_initial.sql.

-- Since when something is to be fixed: the first of its open findings. The migration of what
-- is in use makes the same index on its branch. One of them goes when they meet.
CREATE INDEX findings_open_fix_opened ON findings(fix, opened_at) WHERE state = 'open';

-- The findings whose answer is not in a table of numbers: store/vulnerabilities.go, rowFacets
-- has the same numbers. Everything that the answer follows from is in the index.
CREATE INDEX findings_open_read ON findings(fix, machine, detection, facet, accepted_until, urgency, owner, tier, reviewed, basis, missing_json, severity)
    WHERE state = 'open' AND (facet BETWEEN 72 AND 143 OR facet >= 360);

-- The few exceptions in force with a scope that is wider than one finding. Every finding that
-- opens looks for one, and since a whole vulnerability can be accepted there are a thousand of
-- the others for one machine.
CREATE INDEX exceptions_wide ON exceptions(scope, created_at, id) WHERE ended_at = 0 AND scope != 'finding';

-- What people decided about findings, in the order of time.
CREATE INDEX finding_events_decided ON finding_events(at, kind, by_actor, finding) WHERE scan IS NULL AND NOT (kind = 'work' AND reason = 'task') AND kind IN ('accepted', 'acceptance_extended', 'acceptance_ended', 'work');

-- The fixes that one piece of work ends together, which is what a task is about: after an
-- update was installed, its findings wait for a restart under another kind of fix, and that
-- is the same work (core.WorkedKinds). Any other fix stands for itself.
CREATE VIEW fix_work(fix, also) AS
    SELECT x.seq, y.seq FROM fixes x JOIN (SELECT 'update' AS kind UNION ALL SELECT 'restart' UNION ALL SELECT 'stop' UNION ALL SELECT 'live_patch') k
        JOIN fixes y ON y.fix = k.kind || substr(x.fix, instr(x.fix, '|'))
        WHERE substr(x.fix, 1, instr(x.fix, '|') - 1) IN ('update', 'restart', 'stop', 'live_patch')
    UNION ALL SELECT x.seq, x.seq FROM fixes x WHERE substr(x.fix, 1, instr(x.fix, '|') - 1) NOT IN ('update', 'restart', 'stop', 'live_patch');

-- A flaw of which no row of version data names a fix was kept under one fix for all packages,
-- "unknown||||". It gets the package now, so that OpenSSH and nginx are two things.
INSERT OR IGNORE INTO fixes (fix) SELECT DISTINCT x.fix || p.name FROM findings f JOIN fixes x ON x.seq = f.fix JOIN packages p ON p.seq = f.package WHERE x.fix LIKE '%||||' AND p.name != '' AND instr(p.name, '|') = 0;
UPDATE findings SET fix = (SELECT y.seq FROM fixes x JOIN packages p ON p.seq = findings.package JOIN fixes y ON y.fix = x.fix || p.name WHERE x.seq = findings.fix)
    WHERE fix IN (SELECT seq FROM fixes WHERE fix LIKE '%||||') AND package IN (SELECT seq FROM packages WHERE name != '' AND instr(name, '|') = 0);

-- A flaw was called exposed also when a setting that can prevent it could not be read. The
-- result says so in a note, and the finding says it now too. The next scan names the fact.
UPDATE findings SET missing_json = '["setting"]' WHERE verdict = 'exposed' AND missing_json = '' AND origin != 'feed' AND (
    shape IN (SELECT seq FROM finding_shapes WHERE shape LIKE '%"mitigation % could not be evaluated%') OR seq IN (SELECT finding FROM finding_results WHERE result_json LIKE '%"mitigation % could not be evaluated%'));
