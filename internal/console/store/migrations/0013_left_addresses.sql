-- The host key that was approved for an address which its machine has left. A new machine at
-- this address is compared with it, as with the key of a deleted one: whoever can move machines
-- cannot accept another key there as a first one. The conventions are those of 0001_initial.sql.
CREATE TABLE left_addresses (
    address      TEXT PRIMARY KEY,                       -- a part of machines.target: "10.0.0.5:22"
    machine_name TEXT NOT NULL,
    type         TEXT NOT NULL,
    key          BLOB NOT NULL,
    fingerprint  TEXT NOT NULL,
    last_seen_at INTEGER NOT NULL,
    decided_by   TEXT NOT NULL,
    decided_at   INTEGER NOT NULL,
    left_at      INTEGER NOT NULL
) STRICT;
