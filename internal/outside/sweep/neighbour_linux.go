package sweep

import (
	"encoding/binary"
	"net"
	"net/netip"
	"syscall"
)

const (
	rtmGetNeigh = 30
	rtmNewNeigh = 28
	ndaDst      = 1
	ndaAddress  = 2 // NDA_LLADDR
	// States of an entry (linux/neighbour.h).
	nudReachable = 0x02 // answered in the last half minute or so
	nudFailed    = 0x20
	nudNoARP     = 0x40
)

// ReadNeighbours reads the table of neighbours of this machine over netlink.
// The kernel has filled it when it asked for the card address of each address
// that got a ping or a connection. Reading it needs no right and sends nothing.
func ReadNeighbours() (map[netip.Addr]Neighbour, error) {
	b, err := syscall.NetlinkRIB(rtmGetNeigh, syscall.AF_INET)
	if err != nil {
		return nil, err
	}
	msgs, err := syscall.ParseNetlinkMessage(b)
	if err != nil {
		return nil, err
	}
	out := map[netip.Addr]Neighbour{}
	for _, m := range msgs {
		if m.Header.Type != rtmNewNeigh || len(m.Data) < 12 {
			continue
		}
		state := binary.NativeEndian.Uint16(m.Data[8:10])
		if state&nudNoARP != 0 {
			continue
		}
		var addr netip.Addr
		var card net.HardwareAddr
		for rest := m.Data[12:]; len(rest) >= 4; {
			size, kind := int(binary.NativeEndian.Uint16(rest)), binary.NativeEndian.Uint16(rest[2:])
			if size < 4 || size > len(rest) {
				break
			}
			switch value := rest[4:size]; kind {
			case ndaDst:
				addr, _ = netip.AddrFromSlice(value)
			case ndaAddress:
				card = append(net.HardwareAddr(nil), value...)
			}
			rest = rest[min(len(rest), (size+3)&^3):]
		}
		if !addr.IsValid() {
			continue
		}
		n := Neighbour{There: len(card) == 6 && state&nudReachable != 0, Gone: state&nudFailed != 0}
		if len(card) == 6 && !n.Gone {
			n.Card = card
		}
		if old, twice := out[addr]; twice && (old.There || !n.There && !old.Gone) { // on another interface
			continue
		}
		out[addr] = n
	}
	return out, nil
}
