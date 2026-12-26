-- What a scan saw and measured beside its findings, and what the pages keep since
-- then: design/PAGES.md sections 10 and 12. The conventions are those of 0001_initial.sql. A row of before has no value in
-- the new columns, and that means "not measured" and never zero.

-- What listens and what runs on a machine, as the last good scan saw it:
-- core.MachineServices. '' until a scan of this version has read the machine.
ALTER TABLE machines ADD COLUMN services_json TEXT NOT NULL DEFAULT '';

-- The programs of services_json that run, by each name under which an update can name
-- their package: the source, and what is installed of it. "What has to start again?"
-- asks it for a whole list of updates.
CREATE TABLE machine_programs (
    package TEXT NOT NULL,
    machine INTEGER NOT NULL REFERENCES machines(seq) ON DELETE CASCADE,
    program TEXT NOT NULL,
    unit    TEXT NOT NULL,                             -- '' when no service starts it
    PRIMARY KEY (package, machine, program, unit)
) STRICT, WITHOUT ROWID;
CREATE INDEX machine_programs_machine ON machine_programs(machine);

-- What a scan found out about each of its machines beside the numbers of the report.
-- NULL: it was not measured, because the scan is older than these columns, or because
-- it did not get that far.
ALTER TABLE scan_targets ADD COLUMN used_exposed INTEGER;      -- exposed findings that attackers use, proven
ALTER TABLE scan_targets ADD COLUMN used_version INTEGER;      -- the same, exposed by version alone
ALTER TABLE scan_targets ADD COLUMN before_exposed INTEGER;    -- what was open on a machine that this scan could not check, proven
ALTER TABLE scan_targets ADD COLUMN before_version INTEGER;

-- How long each detection took to decide at the last good scan of a machine, in
-- microseconds: {"CVE-2024-6387": 312}. The next scan replaces it.
CREATE TABLE detection_times (
    machine    INTEGER PRIMARY KEY REFERENCES machines(seq) ON DELETE CASCADE,
    scan       INTEGER NOT NULL,                       -- scans.seq
    times_json TEXT NOT NULL
) STRICT;

-- How many exposed findings were late at the end of a day, by machine. The date of a
-- finding can move, so nothing can tell it later. A day without a row in late_days was
-- not measured, and a machine without one in late_machines had none.
CREATE TABLE late_days (
    day INTEGER PRIMARY KEY,                           -- days since 1970
    at  INTEGER NOT NULL
) STRICT;
CREATE TABLE late_machines (
    day     INTEGER NOT NULL REFERENCES late_days(day) ON DELETE CASCADE,
    machine INTEGER NOT NULL REFERENCES machines(seq) ON DELETE CASCADE,
    n       INTEGER NOT NULL,
    PRIMARY KEY (day, machine)
) STRICT, WITHOUT ROWID;
CREATE INDEX late_machines_machine ON late_machines(machine);

-- On how many machines was something open at the end of a day that attackers used?
CREATE INDEX finding_spans_used ON finding_spans(end_day, start_day, machine) WHERE kev = 1 AND verdict = 'exposed' AND accepted = 0;

-- Addresses that no search of a network tries any more, because a person said so.
CREATE TABLE discovery_left_out (
    address_key TEXT PRIMARY KEY,                      -- as in discovered_hosts
    address     TEXT NOT NULL,
    name        TEXT NOT NULL DEFAULT '',
    left_by     TEXT NOT NULL,
    left_at     INTEGER NOT NULL
) STRICT, WITHOUT ROWID;
ALTER TABLE discoveries ADD COLUMN left_out INTEGER NOT NULL DEFAULT 0;   -- addresses that this run did not try. Nobody could leave one out before
