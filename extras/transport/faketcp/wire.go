package faketcp

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"
)

const (
	defaultHandshakeTimeout = 5 * time.Second
	defaultIdleTimeout      = 120 * time.Second
	defaultHalfOpenTimeout  = 15 * time.Second
	defaultGCInterval       = 15 * time.Second
	defaultMaxHalfOpen      = 4096
	defaultMaxSessions      = 65536
	defaultRecvQueueSize    = 1024
)

// ErrUnsupported is returned on non-Linux platforms.
var ErrUnsupported = errors.New("faketcp transport is only supported on Linux")

var errStartupDrainLimit = errors.New("faketcp: exceeded startup packet drain limit")

// BoundInfo describes the resolved local address and IP families bound by a
// FakeTCP server listener before packet processing starts.
type BoundInfo struct {
	LocalAddr net.Addr
	IPv4      bool
	IPv6      bool
}

// Options configures FakeTCP client and server connections.
type Options struct {
	// HandshakeTimeout limits client fake 3-way handshake duration. Defaults to 5s.
	HandshakeTimeout time.Duration
	// IdleTimeout limits server session inactivity before GC. Defaults to 120s.
	IdleTimeout time.Duration
	// MaxSessions limits total tracked server sessions (half-open + established).
	// Defaults to 65536.
	MaxSessions int
	// Control is invoked on underlying raw socket and route-probe file descriptors
	// before use (e.g. SO_BINDTODEVICE, SO_MARK).
	Control func(fd int) error
	// BeforeStart is invoked on server Listen after port reservation and raw
	// sockets are bound, and before pre-start buffered packets are drained and
	// readLoop/gcLoop start. This guarantees FakeTCP never emits SYN|ACK before
	// anti-RST rules installed in BeforeStart are active and never processes
	// stale pre-rule queued packets. It does not prevent normal closed-port
	// kernel RST packets arriving before the caller installs firewall rules.
	// Returning an error closes all bound sockets and fails Listen.
	BeforeStart func(info BoundInfo) error

	// Internal test overrides (zero means default).
	halfOpenTimeout time.Duration
	gcInterval      time.Duration
	maxHalfOpen     int
}

func (o Options) withDefaults() Options {
	if o.HandshakeTimeout <= 0 {
		o.HandshakeTimeout = defaultHandshakeTimeout
	}
	if o.IdleTimeout <= 0 {
		o.IdleTimeout = defaultIdleTimeout
	}
	if o.halfOpenTimeout <= 0 {
		o.halfOpenTimeout = defaultHalfOpenTimeout
	}
	if o.gcInterval <= 0 {
		o.gcInterval = defaultGCInterval
	}
	if o.maxHalfOpen <= 0 {
		o.maxHalfOpen = defaultMaxHalfOpen
	}
	if o.MaxSessions <= 0 {
		o.MaxSessions = defaultMaxSessions
	}
	return o
}

// BoundFamilies is implemented by server FakeTCP PacketConns so callers can
// inspect which IP families were actually bound (e.g., when wildcard listen
// degrades to IPv4-only on hosts without IPv6).
type BoundFamilies interface {
	BoundFamilies() (ipv4, ipv6 bool)
}

// rawPacket represents a single TCP segment (IP header already stripped) read from a wire.
type rawPacket struct {
	LocalIP  netip.Addr // Local destination IP (valid on IPv4/memWire; may be invalid on Linux IPv6 offload)
	RemoteIP netip.Addr // Peer source IP (always Unmap-normalized)
	Payload  []byte     // Raw TCP segment bytes (header + payload)
}

// packetWire abstracts raw TCP segment I/O so the state machine and QUIC
// integration can be tested without root privileges.
type packetWire interface {
	ReadPacket(buf []byte) (rawPacket, error)
	WritePacket(localIP, remoteIP netip.Addr, tcpSegment []byte) error
	// ChecksumOffload reports whether the kernel handles TX checksum calculation
	// and RX checksum verification (true for Linux IPv6 with IPV6_CHECKSUM=16).
	ChecksumOffload() bool
	IsIPv6() bool
	LocalPort() uint16
	LocalAddr() net.Addr
	SetReadDeadline(t time.Time) error
	SetWriteDeadline(t time.Time) error
	SetReadBuffer(bytes int) error
	SetWriteBuffer(bytes int) error
	Close() error
}

type drainableWire interface {
	Drain() error
}

func normalizeIP(ip net.IP) netip.Addr {
	if len(ip) == 0 {
		return netip.Addr{}
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return netip.Addr{}
	}
	return addr.Unmap()
}

func addrToAddrPort(addr net.Addr) (netip.AddrPort, error) {
	switch a := addr.(type) {
	case *net.UDPAddr:
		if a == nil {
			return netip.AddrPort{}, errors.New("faketcp: nil udp addr")
		}
		ip := normalizeIP(a.IP)
		if !ip.IsValid() {
			return netip.AddrPort{}, fmt.Errorf("faketcp: invalid ip in addr %v", a)
		}
		return netip.AddrPortFrom(ip, uint16(a.Port)), nil
	case *net.TCPAddr:
		if a == nil {
			return netip.AddrPort{}, errors.New("faketcp: nil tcp addr")
		}
		ip := normalizeIP(a.IP)
		if !ip.IsValid() {
			return netip.AddrPort{}, fmt.Errorf("faketcp: invalid ip in addr %v", a)
		}
		return netip.AddrPortFrom(ip, uint16(a.Port)), nil
	default:
		ap, err := netip.ParseAddrPort(addr.String())
		if err != nil {
			return netip.AddrPort{}, fmt.Errorf("faketcp: unsupported addr %T (%v): %w", addr, addr, err)
		}
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), nil
	}
}

func addrPortToUDPAddr(ap netip.AddrPort) *net.UDPAddr {
	ip := ap.Addr().Unmap()
	return &net.UDPAddr{
		IP:   net.IP(ip.AsSlice()),
		Port: int(ap.Port()),
	}
}
