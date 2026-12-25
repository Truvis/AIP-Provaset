package rows

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"

	"provaset/internal/model"
)

// Unpack returns the content of a gzip file that must be exactly rawSize
// bytes long. It stops one byte after rawSize, whatever the file would still
// unpack to, so a small file cannot fill the memory. The file must be one
// gzip member with nothing after it.
//
// The caller has checked size and sha256 of the packed bytes before.
func Unpack(packed []byte, rawSize int64) ([]byte, error) {
	if rawSize < 1 || rawSize > model.MaxBundleRawBytes {
		return nil, fmt.Errorf("raw_size %d is outside 1..%d", rawSize, model.MaxBundleRawBytes)
	}
	r := bytes.NewReader(packed)
	z, err := gzip.NewReader(r)
	if err != nil {
		return nil, fmt.Errorf("not a gzip file: %w", err)
	}
	z.Multistream(false)
	// The buffer grows with what really arrives. raw_size alone could name
	// 64 MB for a file of a few bytes.
	var out bytes.Buffer
	out.Grow(int(min(rawSize, int64(len(packed))*8, model.MaxBundleRawBytes)) + 1)
	// Asking for one byte more than there should be also makes the reader see
	// the end of the data, and only there it looks at the checksum.
	n, err := io.Copy(&out, io.LimitReader(z, rawSize+1))
	switch {
	case n > rawSize:
		return nil, fmt.Errorf("unpacks to more than the %d bytes the index says", rawSize)
	case err != nil:
		return nil, fmt.Errorf("damaged gzip data: %w", err)
	case n < rawSize:
		return nil, fmt.Errorf("unpacks to %d bytes, the index says %d", n, rawSize)
	}
	if r.Len() != 0 {
		return nil, fmt.Errorf("%d bytes follow the gzip data", r.Len())
	}
	return out.Bytes(), nil
}
