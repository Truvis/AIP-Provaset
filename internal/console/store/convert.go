package store

import (
	"bytes"
	"compress/gzip"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"provaset/internal/console/core"
)

// ms is a time as it is stored: milliseconds, 0 for the zero time.
func ms(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixMilli()
}

// at reads a stored time into dest.
type at struct{ dest *time.Time }

func (a at) Scan(src any) error {
	n, ok := src.(int64)
	if !ok {
		return fmt.Errorf("a time is stored as %T", src)
	}
	*a.dest = time.Time{}
	if n != 0 {
		*a.dest = time.UnixMilli(n).UTC()
	}
	return nil
}

// null stores "" as NULL. Foreign keys need that.
func null(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// orEmpty reads NULL as "".
type orEmpty struct{ dest *string }

func (o orEmpty) Scan(src any) error {
	switch v := src.(type) {
	case nil:
		*o.dest = ""
	case string:
		*o.dest = v
	default:
		return fmt.Errorf("text is stored as %T", src)
	}
	return nil
}

// asJSON stores v as JSON text.
type asJSON struct{ v any }

func (j asJSON) Value() (driver.Value, error) {
	data, err := json.Marshal(j.v)
	return string(data), err
}

// fromJSON reads JSON text into dest. Empty text leaves dest as it is.
type fromJSON struct{ dest any }

func (j fromJSON) Scan(src any) error {
	s, ok := src.(string)
	if !ok {
		return fmt.Errorf("JSON is stored as %T", src)
	}
	if s == "" {
		return nil
	}
	return json.Unmarshal([]byte(s), j.dest)
}

// orNull is fromJSON for a column that can be NULL.
type orNull struct{ dest any }

func (j orNull) Scan(src any) error {
	if src == nil {
		return nil
	}
	return fromJSON(j).Scan(src)
}

// names reads a JSON list. An empty one is nil.
type names struct{ dest *[]string }

func (n names) Scan(src any) error {
	*n.dest = nil
	err := fromJSON{n.dest}.Scan(src)
	if len(*n.dest) == 0 {
		*n.dest = nil
	}
	return err
}

// actor stores who did something. Nobody is "".
func actor(a core.Actor) any {
	if a.IsZero() {
		return ""
	}
	return asJSON{a}
}

func joinRoles(rs core.Roles) string {
	names := make([]string, len(rs))
	for i, r := range rs {
		names[i] = string(r)
	}
	return strings.Join(names, ",")
}

type roles struct{ dest *core.Roles }

func (r roles) Scan(src any) error {
	s, ok := src.(string)
	if !ok {
		return fmt.Errorf("roles are stored as %T", src)
	}
	*r.dest = core.Roles{}
	if s == "" {
		return nil
	}
	parsed, err := core.ParseRoles(strings.Split(s, ","))
	if err == nil {
		*r.dest = parsed
	}
	return err
}

// digest reads a 32 byte hash.
type digest struct{ dest *[32]byte }

func (d digest) Scan(src any) error {
	b, ok := src.([]byte)
	if !ok || len(b) != 32 {
		return errors.New("a stored hash does not have 32 bytes")
	}
	copy(d.dest[:], b)
	return nil
}

// sealed stores nil as NULL.
func sealed(s core.Sealed) any {
	if len(s) == 0 {
		return nil
	}
	return []byte(s)
}

// maxUnpacked bounds what a stored file may grow to when it is unpacked.
const maxUnpacked = 512 << 20

func pack(data []byte) ([]byte, error) {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	if _, err := w.Write(data); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func unpack(data []byte) ([]byte, error) {
	r, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("a stored file is damaged: %w", err)
	}
	out, err := io.ReadAll(io.LimitReader(r, maxUnpacked+1))
	if err != nil {
		return nil, fmt.Errorf("a stored file is damaged: %w", err)
	}
	if len(out) > maxUnpacked {
		return nil, errors.New("a stored file is larger than 512 MB unpacked")
	}
	return out, nil
}
