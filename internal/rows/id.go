package rows

import "provaset/internal/cve"

// ID is a CVE id in eight bytes. Two million rows fit into 16 MB that way.
type ID = cve.ID

// ParseCVE reads a full CVE id. ok is false for any other identifier.
func ParseCVE(s string) (id ID, ok bool) { return cve.ParseCVE(s) }

var errID = cve.ErrID

func parseID(s []byte) (ID, error) { return cve.Parse(s) }
