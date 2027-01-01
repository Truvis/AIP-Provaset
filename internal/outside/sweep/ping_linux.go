package sweep

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"syscall"
	"time"
)

// Ping sockets (icmp(7), "ping_group_range") let a program without any right
// send echo requests and nothing else. The kernel writes the header and the
// checksum and gives the socket only the answers to its own requests. Docker
// allows them inside of a container with its own network. Most hosts do not.

type pingSocket struct {
	conn    net.PacketConn
	secret  [32]byte // made anew for each run, see word
	replies chan netip.Addr
	done    chan struct{}
	once    sync.Once
	mu      sync.Mutex
	seq     uint16
}

// OpenPing opens a ping socket for IPv4. The error matches os.ErrPermission
// when the machine does not allow it.
func OpenPing() (Pinger, error) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC|syscall.SOCK_NONBLOCK, syscall.IPPROTO_ICMP)
	if err != nil {
		return nil, os.NewSyscallError("ping socket", err)
	}
	// Without an address the network package does not know the socket.
	if err := syscall.Bind(fd, &syscall.SockaddrInet4{}); err != nil {
		syscall.Close(fd)
		return nil, os.NewSyscallError("ping socket", err)
	}
	f := os.NewFile(uintptr(fd), "ping")
	conn, err := net.FilePacketConn(f)
	f.Close() // conn has a copy
	if err != nil {
		return nil, err
	}
	p := &pingSocket{conn: conn, replies: make(chan netip.Addr, 256), done: make(chan struct{})}
	rand.Read(p.secret[:])
	go p.read()
	return p, nil
}

// word is the 8 bytes of data for one address. Each address gets others: a device
// that is asked must not be able to answer in the name of its neighbours, whom the
// search would then take for devices that fell silent.
func (p *pingSocket) word(to netip.Addr) [8]byte {
	a := to.As16()
	sum := sha256.Sum256(append(p.secret[:], a[:]...))
	return [8]byte(sum[:8])
}

// Send sends one echo request with 8 bytes of data.
func (p *pingSocket) Send(to netip.Addr) error {
	to = to.Unmap()
	if !to.Is4() {
		return errors.ErrUnsupported
	}
	p.mu.Lock()
	p.seq++
	seq := p.seq
	p.mu.Unlock()
	msg := make([]byte, 16)
	msg[0] = 8 // echo request. The kernel fills in the identifier and the checksum
	binary.BigEndian.PutUint16(msg[6:], seq)
	word := p.word(to)
	copy(msg[8:], word[:])
	_, err := p.conn.WriteTo(msg, &net.UDPAddr{IP: to.AsSlice()})
	return err
}

func (p *pingSocket) Replies() <-chan netip.Addr { return p.replies }

func (p *pingSocket) read() {
	defer close(p.replies)
	buf := make([]byte, 1500)
	for {
		n, from, err := p.conn.ReadFrom(buf)
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			time.Sleep(time.Millisecond) // an error report about one of the addresses
			continue
		}
		// 0 is an echo reply. It has to bring our own data back.
		if n != 16 || buf[0] != 0 {
			continue
		}
		if u, ok := from.(*net.UDPAddr); ok {
			if a, ok := netip.AddrFromSlice(u.IP); ok && [8]byte(buf[8:16]) == p.word(a.Unmap()) {
				select {
				case p.replies <- a.Unmap():
				case <-p.done:
					return
				}
			}
		}
	}
}

func (p *pingSocket) Close() error {
	var err error
	p.once.Do(func() { close(p.done); err = p.conn.Close() })
	return err
}
