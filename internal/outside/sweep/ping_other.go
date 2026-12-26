//go:build !linux

package sweep

import (
	"errors"
	"net/netip"
)

// OpenPing needs Linux. The run then uses TCP only.
func OpenPing() (Pinger, error) { return nil, errors.ErrUnsupported }

// ReadNeighbours needs Linux.
func ReadNeighbours() (map[netip.Addr]Neighbour, error) { return nil, errors.ErrUnsupported }
