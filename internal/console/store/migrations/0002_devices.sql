-- What a search knows about a device, and the record of everything it has sent
-- (docs/PLATFORMS.md stage 3). The conventions are those of 0001_initial.sql.

ALTER TABLE discoveries ADD COLUMN details_json TEXT NOT NULL DEFAULT '';      -- core.DiscoveryDetails
ALTER TABLE discovered_hosts ADD COLUMN device_json TEXT NOT NULL DEFAULT ''; -- core.DeviceDetails

-- Lines of JSON, packed with gzip, a part for each time the run was saved.
CREATE TABLE discovery_records (
    discovery_id TEXT NOT NULL REFERENCES discoveries(id) ON DELETE CASCADE,
    part         INTEGER NOT NULL,
    lines        INTEGER NOT NULL,
    contents     BLOB NOT NULL,
    PRIMARY KEY (discovery_id, part)
) STRICT;
