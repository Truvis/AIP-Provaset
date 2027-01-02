-- Custom reports: docs/CONSOLE_NEXT.md N14. The conventions are those of
-- 0001_initial.sql.

-- What a user has collected in the lists for a report. A report takes a copy.
-- An entry has no foreign key: it can name a CVE, and one whose object is gone
-- is shown as such.
CREATE TABLE report_basket (
    user_id  TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind     TEXT NOT NULL CHECK (kind IN ('finding', 'machine', 'detection', 'update')),
    ref      TEXT NOT NULL,
    added_at INTEGER NOT NULL,
    PRIMARY KEY (user_id, kind, ref)
) STRICT;
CREATE INDEX report_basket_added ON report_basket(added_at);

-- Pictures for one report, apart from those of the brands.
CREATE TABLE report_logos (
    id         TEXT PRIMARY KEY,
    type       TEXT NOT NULL CHECK (type IN ('image/png', 'image/jpeg')),
    data       BLOB NOT NULL,
    created_by TEXT NOT NULL,
    created_at INTEGER NOT NULL
) STRICT;
