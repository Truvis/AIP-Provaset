-- What is known about attacks on the flaws of this console, and which packages
-- are installed where: docs/CONSOLE_NEXT.md N11 and N13. The conventions are those
-- of 0001_initial.sql.

-- The answer to "do attackers use it?" for each flaw that has or had a finding, as
-- the content in use gives it. It has a table of its own because a row of
-- detections is long, and a filter looks at tens of thousands of these.
-- An open finding of a flaw that is used has kev = 1, and no other one has.
CREATE TABLE attack_states (
    detection INTEGER PRIMARY KEY REFERENCES detections(seq) ON DELETE CASCADE,
    answer    INTEGER NOT NULL CHECK (answer BETWEEN 0 AND 3),   -- 0 not known, 1 no report found, 2 exploit code public, 3 used
    flags     INTEGER NOT NULL,                        -- 1 on CISA's list, 2 threat report, 4 assessed by CISA, 8 ransomware, 16 save the evidence first
    since     TEXT NOT NULL                            -- the first day that a source names, '' for none
) STRICT;
CREATE INDEX attack_states_answer ON attack_states(answer, detection);

-- A database of version 1 knows the list of CISA and nothing else.
INSERT INTO attack_states (detection, answer, flags, since) SELECT DISTINCT detection, 3, 1, '' FROM findings WHERE kev = 1 AND state = 'open';

-- What became known with a new content, for the time line and the page of a flaw.
CREATE TABLE attack_changes (
    seq             INTEGER PRIMARY KEY,
    at              INTEGER NOT NULL,
    detection       INTEGER NOT NULL REFERENCES detections(seq) ON DELETE CASCADE,
    kind            TEXT NOT NULL CHECK (kind IN ('answer', 'ransomware', 'cisa')),
    before_json     TEXT NOT NULL,                     -- core.AttackState
    after_json      TEXT NOT NULL,
    content_version INTEGER NOT NULL,
    machines        INTEGER NOT NULL,                  -- with an open finding at that moment
    exposed         INTEGER NOT NULL
) STRICT;
CREATE INDEX attack_changes_at ON attack_changes(at, seq);
CREATE INDEX attack_changes_detection ON attack_changes(detection, seq);
CREATE TRIGGER attack_changes_no_update BEFORE UPDATE ON attack_changes
BEGIN SELECT raise(ABORT, 'what became known about attacks cannot be changed'); END;

-- The packages of the last good scan by the source that they were built from, so
-- that "who has it, and who does not?" does not open the list of every machine.
-- machine_inventory stays the original. listed is 0 for a machine whose list is
-- not in here yet: one of version 1 until its next scan.
CREATE TABLE installed_names (
    seq  INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE
) STRICT;
CREATE TABLE installed (
    source  INTEGER NOT NULL REFERENCES installed_names(seq),
    machine INTEGER NOT NULL REFERENCES machines(seq) ON DELETE CASCADE,
    package INTEGER NOT NULL REFERENCES installed_names(seq),
    version TEXT NOT NULL,
    PRIMARY KEY (source, machine, package, version)
) STRICT, WITHOUT ROWID;
CREATE INDEX installed_machine ON installed(machine);
CREATE INDEX installed_package ON installed(package, machine);
ALTER TABLE machine_inventory ADD COLUMN listed INTEGER NOT NULL DEFAULT 0;

-- The flaws that a finished report names, for "where it stands in reports". A
-- report of the time before this table is not in it. The text is the CVE, because
-- a threat brief can be about a flaw that no machine has.
CREATE TABLE report_flaws (
    flaw      TEXT NOT NULL,
    report_id TEXT NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
    PRIMARY KEY (flaw, report_id)
) STRICT, WITHOUT ROWID;
CREATE INDEX report_flaws_report ON report_flaws(report_id);

-- The scan that opened a finding, without a look at the span itself: 50,000
-- findings are grouped by it on one page.
CREATE INDEX finding_spans_scan ON finding_spans(finding, start_at, start_scan);
