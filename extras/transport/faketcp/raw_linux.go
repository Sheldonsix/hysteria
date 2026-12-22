//go:build linux

package faketcp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	defaultRawRecvBuf      = 4 * 1024 * 1024
	defaultRawSendBuf      = 2 * 1024 * 1024
	maxStartupDrainPackets = 4096
	maxStartupDrainEINTR   = 1024
)

// Dial establishes a FakeTCP client connection to remoteAddr on Linux.
func Dial(remoteAddr *net.UDPAddr, opts Options) (net.PacketConn, error) {
	if remoteAddr == nil || remoteAddr.Port <= 0 || remoteAddr.Port > 65535 {
		return nil, errors.New("faketcp: invalid remote address")
	}
	remoteIP := normalizeIP(remoteAddr.IP)
	if !remoteIP.IsValid() {
		return nil, fmt.Errorf("faketcp: invalid remote IP %v", remoteAddr.IP)
	}
	remotePort := uint16(remoteAddr.Port)
	isV6 := remoteIP.Is6()

	domain := unix.AF_INET
	if isV6 {
		domain = unix.AF_INET6
	}

	var localIP netip.Addr
	if !isV6 {
		var err error
		localIP, err = probeLocalIPv4(remoteIP, remotePort, opts.Control)
		if err != nil {
			return nil, fmt.Errorf("faketcp: failed to determine local IPv4 for %s: %w", remoteAddr, err)
		}
	}

	dummyFD, localPort, err := reserveTCPPort(domain, localIP, 0)
	if err != nil {
		return nil, fmt.Errorf("faketcp: failed to reserve local port: %w", err)
	}

	wire, err := newLinuxRawWire(domain, localIP, localPort, remotePort, false, dummyFD, opts.Control)
	if err != nil {
		_ = unix.Close(dummyFD)
		return nil, err
	}

	return dialPacketConnWithWire(wire, localIP, netip.AddrPortFrom(remoteIP, remotePort), opts)
}

// Listen starts a FakeTCP server listener on listenAddr on Linux.
func Listen(listenAddr *net.UDPAddr, opts Options) (net.PacketConn, error) {
	var rawIP net.IP
	var port uint16
	if listenAddr != nil {
		if listenAddr.Port < 0 || listenAddr.Port > 65535 {
			return nil, fmt.Errorf("faketcp: invalid listen port %d", listenAddr.Port)
		}
		rawIP = listenAddr.IP
		port = uint16(listenAddr.Port)
	}

	// Determine IPv4-only, IPv6-only, or dual-stack wildcard listen.
	dualWildcard := len(rawIP) == 0 || (rawIP.To4() == nil && rawIP.Equal(net.IPv6zero))
	var wires []packetWire
	var boundV4, boundV6 bool
	var resolvedAddr *net.UDPAddr

	if dualWildcard {
		v4Dummy, assignedPort, err := reserveTCPPort(unix.AF_INET, netip.Addr{}, port)
		if err != nil {
			return nil, fmt.Errorf("faketcp: failed to reserve IPv4 port %d: %w", port, err)
		}
		v4Wire, err := newLinuxRawWire(unix.AF_INET, netip.Addr{}, assignedPort, 0, true, v4Dummy, opts.Control)
		if err != nil {
			_ = unix.Close(v4Dummy)
			return nil, err
		}
		wires = append(wires, v4Wire)
		boundV4 = true

		// Attempt IPv6 on the same port; gracefully degrade if host kernel disables IPv6.
		v6Dummy, _, err := reserveTCPPort(unix.AF_INET6, netip.Addr{}, assignedPort)
		if err == nil {
			v6Wire, werr := newLinuxRawWire(unix.AF_INET6, netip.Addr{}, assignedPort, 0, true, v6Dummy, opts.Control)
			if werr == nil {
				wires = append(wires, v6Wire)
				boundV6 = true
			} else {
				_ = unix.Close(v6Dummy)
				if !isIPv6Unsupported(werr) {
					_ = v4Wire.Close()
					return nil, werr
				}
			}
		} else if !isIPv6Unsupported(err) {
			_ = v4Wire.Close()
			return nil, fmt.Errorf("faketcp: failed to reserve IPv6 port %d: %w", assignedPort, err)
		}

		if boundV6 {
			resolvedAddr = &net.UDPAddr{IP: net.IPv6zero, Port: int(assignedPort)}
		} else {
			resolvedAddr = &net.UDPAddr{IP: net.IPv4zero, Port: int(assignedPort)}
		}
	} else {
		bindIP := normalizeIP(rawIP)
		if !bindIP.IsValid() {
			return nil, fmt.Errorf("faketcp: invalid listen IP %v", rawIP)
		}
		if bindIP.Is4() {
			dummyFD, assignedPort, err := reserveTCPPort(unix.AF_INET, bindIP, port)
			if err != nil {
				return nil, fmt.Errorf("faketcp: failed to reserve IPv4 port %d: %w", port, err)
			}
			wire, err := newLinuxRawWire(unix.AF_INET, bindIP, assignedPort, 0, bindIP.IsUnspecified(), dummyFD, opts.Control)
			if err != nil {
				_ = unix.Close(dummyFD)
				return nil, err
			}
			wires = append(wires, wire)
			boundV4 = true
			resolvedAddr = &net.UDPAddr{IP: net.IP(bindIP.AsSlice()), Port: int(assignedPort)}
		} else {
			dummyFD, assignedPort, err := reserveTCPPort(unix.AF_INET6, bindIP, port)
			if err != nil {
				return nil, fmt.Errorf("faketcp: failed to reserve IPv6 port %d: %w", port, err)
			}
			wire, err := newLinuxRawWire(unix.AF_INET6, bindIP, assignedPort, 0, bindIP.IsUnspecified(), dummyFD, opts.Control)
			if err != nil {
				_ = unix.Close(dummyFD)
				return nil, err
			}
			wires = append(wires, wire)
			boundV6 = true
			resolvedAddr = &net.UDPAddr{IP: net.IP(bindIP.AsSlice()), Port: int(assignedPort)}
		}
	}

	return listenPacketConnWithWires(wires, resolvedAddr, boundV4, boundV6, opts)
}

type linuxRawWire struct {
	file       *os.File
	rawConn    syscall.RawConn
	dummyFD    int
	isIPv6     bool
	bindIP     netip.Addr
	localPort  uint16
	usePktInfo bool

	closeOnce sync.Once
}

func newLinuxRawWire(domain int, bindIP netip.Addr, localPort, remotePort uint16, usePktInfo bool, dummyFD int, control func(fd int) error) (*linuxRawWire, error) {
	isIPv6 := domain == unix.AF_INET6

	fd, err := unix.Socket(domain, unix.SOCK_RAW|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, unix.IPPROTO_TCP)
	if err != nil {
		return nil, wrapPermError("open raw TCP socket", err)
	}

	// Best-effort enlarge socket buffers; kernel caps silently to rmem_max/wmem_max.
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, defaultRawRecvBuf)
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_SNDBUF, defaultRawSendBuf)

	if control != nil {
		if err := control(fd); err != nil {
			_ = unix.Close(fd)
			return nil, fmt.Errorf("faketcp: socket control failed: %w", err)
		}
	}

	if isIPv6 {
		// Offload IPv6 TCP checksum calculation & verification to the Linux kernel (RFC 3542, Linux 2.4+).
		if err := unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_CHECKSUM, 16); err != nil {
			_ = unix.Close(fd)
			return nil, fmt.Errorf("faketcp: failed to set IPV6_CHECKSUM: %w", err)
		}
		if usePktInfo {
			// Receive incoming IPv6 destination address so wildcard multi-IPv6 servers
			// reply from the exact destination address the client dialed.
			if err := unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_RECVPKTINFO, 1); err != nil {
				usePktInfo = false
			}
		}
	}

	if bindIP.IsValid() && !bindIP.IsUnspecified() {
		var sa unix.Sockaddr
		if isIPv6 {
			sa = &unix.SockaddrInet6{Addr: bindIP.As16()}
		} else {
			sa = &unix.SockaddrInet4{Addr: bindIP.As4()}
		}
		if err := unix.Bind(fd, sa); err != nil {
			_ = unix.Close(fd)
			return nil, fmt.Errorf("faketcp: failed to bind raw socket to %s: %w", bindIP, err)
		}
	}

	// Attach classic BPF filter to drop unrelated TCP traffic in the kernel.
	// If an ultra-minimal kernel lacks socket filter support, fall back silently to userspace filtering.
	var filter []unix.SockFilter
	if isIPv6 {
		filter = buildIPv6BPF(localPort, remotePort)
	} else {
		filter = buildIPv4BPF(localPort, remotePort)
	}
	_ = attachClassicBPF(fd, filter)

	file := os.NewFile(uintptr(fd), "faketcp-raw")
	rawConn, err := file.SyscallConn()
	if err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("faketcp: failed to register raw socket with netpoll: %w", err)
	}

	return &linuxRawWire{
		file:       file,
		rawConn:    rawConn,
		dummyFD:    dummyFD,
		isIPv6:     isIPv6,
		bindIP:     bindIP.Unmap(),
		localPort:  localPort,
		usePktInfo: usePktInfo,
	}, nil
}

func (w *linuxRawWire) ReadPacket(buf []byte) (rawPacket, error) {
	var oob [64]byte
	for {
		var n, oobn int
		var from unix.Sockaddr
		var readErr error

		err := w.rawConn.Read(func(fd uintptr) bool {
			if w.isIPv6 && w.usePktInfo {
				n, oobn, _, from, readErr = unix.Recvmsg(int(fd), buf, oob[:], 0)
			} else {
				n, from, readErr = unix.Recvfrom(int(fd), buf, 0)
			}
			if readErr == unix.EAGAIN || readErr == unix.EWOULDBLOCK {
				return false
			}
			return true
		})
		if err != nil {
			return rawPacket{}, err
		}
		if readErr != nil {
			if isTransientRecvError(readErr) {
				continue
			}
			return rawPacket{}, readErr
		}

		if w.isIPv6 {
			sa6, ok := from.(*unix.SockaddrInet6)
			if !ok || n < tcpHeaderMinLen {
				continue
			}
			remoteIP := netip.AddrFrom16(sa6.Addr).Unmap()
			var localIP netip.Addr
			if w.usePktInfo && oobn > 0 {
				localIP = parseIPv6PktInfoDst(oob[:oobn])
			}
			return rawPacket{
				LocalIP:  localIP,
				RemoteIP: remoteIP,
				Payload:  buf[:n],
			}, nil
		}

		srcIP, dstIP, tcpPayload, ok := parseIPv4Packet(buf, n)
		if !ok {
			continue
		}
		if w.bindIP.IsValid() && !w.bindIP.IsUnspecified() && dstIP != w.bindIP {
			continue
		}
		return rawPacket{
			LocalIP:  dstIP,
			RemoteIP: srcIP,
			Payload:  tcpPayload,
		}, nil
	}
}

func (w *linuxRawWire) WritePacket(localIP, remoteIP netip.Addr, tcpSegment []byte) error {
	remoteIP = remoteIP.Unmap()
	localIP = localIP.Unmap()

	var sa unix.Sockaddr
	var oob []byte
	if w.isIPv6 {
		// Linux rawv6_sendmsg requires SockaddrInet6.Port == 0 (otherwise EINVAL).
		sa = &unix.SockaddrInet6{Port: 0, Addr: remoteIP.As16()}
		if w.usePktInfo && localIP.IsValid() && localIP.Is6() && !localIP.IsUnspecified() {
			oob = unix.PktInfo6(&unix.Inet6Pktinfo{Addr: localIP.As16()})
		}
	} else {
		sa = &unix.SockaddrInet4{Port: 0, Addr: remoteIP.As4()}
		if w.usePktInfo && localIP.IsValid() && localIP.Is4() && !localIP.IsUnspecified() {
			oob = unix.PktInfo4(&unix.Inet4Pktinfo{Spec_dst: localIP.As4()})
		}
	}

	return writeRawWithRetry(w.rawConn, func(fd int) error {
		if len(oob) > 0 {
			_, err := unix.SendmsgN(fd, tcpSegment, oob, sa, 0)
			return err
		}
		return unix.Sendto(fd, tcpSegment, 0, sa)
	})
}

// writeRawWithRetry executes a non-blocking raw socket send via rawConn, retrying
// on EAGAIN/EWOULDBLOCK (via netpoll) and EINTR, and treating transient ENOBUFS
// (Linux qdisc/NIC TX queue drop under bursts such as Brutal) as a silent packet
// drop so QUIC loss recovery handles it instead of destroying the connection.
func writeRawWithRetry(rawConn syscall.RawConn, sendFn func(fd int) error) error {
	for {
		var writeErr error
		err := rawConn.Write(func(fd uintptr) bool {
			writeErr = sendFn(int(fd))
			if writeErr == unix.EAGAIN || writeErr == unix.EWOULDBLOCK {
				return false
			}
			return true
		})
		if err != nil {
			return err
		}
		if writeErr == unix.EINTR {
			continue
		}
		if writeErr == unix.ENOBUFS {
			return nil
		}
		return writeErr
	}
}

func drainRawConn(rawConn syscall.RawConn, recvFn func(fd int, buf []byte) error, maxPackets, maxEINTR int) error {
	var discard [1]byte
	var drainErr error
	ctrlErr := rawConn.Control(func(fd uintptr) {
		drained := 0
		eintrCount := 0
		for {
			err := recvFn(int(fd), discard[:])
			if err == unix.EINTR {
				eintrCount++
				if maxEINTR > 0 && eintrCount >= maxEINTR {
					drainErr = fmt.Errorf("faketcp: startup drain interrupted %d times", eintrCount)
					return
				}
				continue
			}
			if err == unix.EAGAIN || err == unix.EWOULDBLOCK {
				return
			}
			if err != nil {
				drainErr = fmt.Errorf("faketcp: startup drain recv failed: %w", err)
				return
			}
			drained++
			if maxPackets > 0 && drained >= maxPackets {
				drainErr = fmt.Errorf("%w (%d packets)", errStartupDrainLimit, drained)
				return
			}
		}
	})
	if ctrlErr != nil {
		return fmt.Errorf("faketcp: startup drain control failed: %w", ctrlErr)
	}
	return drainErr
}

func (w *linuxRawWire) Drain() error {
	return drainRawConn(w.rawConn, func(fd int, buf []byte) error {
		_, _, err := unix.Recvfrom(fd, buf, unix.MSG_DONTWAIT)
		return err
	}, maxStartupDrainPackets, maxStartupDrainEINTR)
}

func (w *linuxRawWire) ChecksumOffload() bool { return w.isIPv6 }
func (w *linuxRawWire) IsIPv6() bool          { return w.isIPv6 }
func (w *linuxRawWire) LocalPort() uint16     { return w.localPort }

func (w *linuxRawWire) LocalAddr() net.Addr {
	var ip net.IP
	if w.bindIP.IsValid() {
		ip = net.IP(w.bindIP.AsSlice())
	} else if w.isIPv6 {
		ip = net.IPv6zero
	} else {
		ip = net.IPv4zero
	}
	return &net.UDPAddr{IP: ip, Port: int(w.localPort)}
}

func (w *linuxRawWire) SetReadDeadline(t time.Time) error  { return w.file.SetReadDeadline(t) }
func (w *linuxRawWire) SetWriteDeadline(t time.Time) error { return w.file.SetWriteDeadline(t) }

func (w *linuxRawWire) SetReadBuffer(bytes int) error {
	var sockErr error
	if err := w.rawConn.Control(func(fd uintptr) {
		sockErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF, bytes)
	}); err != nil {
		return err
	}
	return sockErr
}

func (w *linuxRawWire) SetWriteBuffer(bytes int) error {
	var sockErr error
	if err := w.rawConn.Control(func(fd uintptr) {
		sockErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_SNDBUF, bytes)
	}); err != nil {
		return err
	}
	return sockErr
}

func (w *linuxRawWire) Close() error {
	var err error
	w.closeOnce.Do(func() {
		err = w.file.Close()
		if w.dummyFD >= 0 {
			_ = unix.Close(w.dummyFD)
			w.dummyFD = -1
		}
	})
	return err
}

// reserveTCPPort binds a dummy SOCK_STREAM socket (without listen/connect) so the
// kernel reserves the port and detects EADDRINUSE conflicts early.
func reserveTCPPort(domain int, ip netip.Addr, port uint16) (int, uint16, error) {
	fd, err := unix.Socket(domain, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return -1, 0, err
	}
	if domain == unix.AF_INET6 {
		if err := unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_V6ONLY, 1); err != nil {
			_ = unix.Close(fd)
			return -1, 0, err
		}
	}
	var sa unix.Sockaddr
	if domain == unix.AF_INET6 {
		s6 := &unix.SockaddrInet6{Port: int(port)}
		if ip.IsValid() && ip.Is6() {
			s6.Addr = ip.As16()
		}
		sa = s6
	} else {
		s4 := &unix.SockaddrInet4{Port: int(port)}
		if ip.IsValid() && ip.Is4() {
			s4.Addr = ip.As4()
		}
		sa = s4
	}
	if err := unix.Bind(fd, sa); err != nil {
		_ = unix.Close(fd)
		return -1, 0, err
	}
	boundSA, err := unix.Getsockname(fd)
	if err != nil {
		_ = unix.Close(fd)
		return -1, 0, err
	}
	var assigned uint16
	switch s := boundSA.(type) {
	case *unix.SockaddrInet4:
		assigned = uint16(s.Port)
	case *unix.SockaddrInet6:
		assigned = uint16(s.Port)
	default:
		_ = unix.Close(fd)
		return -1, 0, errors.New("unexpected sockaddr type")
	}
	return fd, assigned, nil
}

// probeLocalIPv4 uses a connected UDP socket (with control applied before connect)
// to query the kernel routing table for the exact outbound source IPv4.
func probeLocalIPv4(remoteIP netip.Addr, remotePort uint16, control func(fd int) error) (netip.Addr, error) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return netip.Addr{}, err
	}
	defer unix.Close(fd)

	if control != nil {
		if err := control(fd); err != nil {
			return netip.Addr{}, err
		}
	}

	if err := unix.Connect(fd, &unix.SockaddrInet4{
		Port: int(remotePort),
		Addr: remoteIP.As4(),
	}); err != nil {
		return netip.Addr{}, err
	}
	sa, err := unix.Getsockname(fd)
	if err != nil {
		return netip.Addr{}, err
	}
	s4, ok := sa.(*unix.SockaddrInet4)
	if !ok {
		return netip.Addr{}, errors.New("unexpected sockaddr from getsockname")
	}
	return netip.AddrFrom4(s4.Addr), nil
}

// parseIPv6PktInfoDst extracts the destination IPv6 address from IPV6_PKTINFO ancillary data.
func parseIPv6PktInfoDst(oob []byte) netip.Addr {
	cmsgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return netip.Addr{}
	}
	for _, cmsg := range cmsgs {
		if cmsg.Header.Level == unix.IPPROTO_IPV6 && cmsg.Header.Type == unix.IPV6_PKTINFO && len(cmsg.Data) >= 16 {
			return netip.AddrFrom16([16]byte(cmsg.Data[:16])).Unmap()
		}
	}
	return netip.Addr{}
}

// parseIPv4Packet validates an IPv4 raw-socket frame, strips the IPv4 header
// respecting IPv4 TotalLength (guarding against link-layer padding), and returns src/dst IPs.
func parseIPv4Packet(buf []byte, n int) (srcIP, dstIP netip.Addr, tcpPayload []byte, ok bool) {
	if n < 20 || len(buf) < n {
		return netip.Addr{}, netip.Addr{}, nil, false
	}
	if buf[0]>>4 != 4 {
		return netip.Addr{}, netip.Addr{}, nil, false
	}
	ihl := int(buf[0]&0x0f) * 4
	if ihl < 20 || ihl > n {
		return netip.Addr{}, netip.Addr{}, nil, false
	}
	totLen := int(binary.BigEndian.Uint16(buf[2:4]))
	if totLen < ihl+tcpHeaderMinLen || totLen > n {
		return netip.Addr{}, netip.Addr{}, nil, false
	}
	srcIP = netip.AddrFrom4([4]byte(buf[12:16]))
	dstIP = netip.AddrFrom4([4]byte(buf[16:20]))
	return srcIP, dstIP, buf[ihl:totLen], true
}

// buildIPv4BPF returns a classic BPF program for AF_INET SOCK_RAW (packet starts at IPv4 header).
// Drops non-initial IPv4 fragments and matches TCP dstPort == localPort (and srcPort == remotePort if non-zero).
func buildIPv4BPF(localPort, remotePort uint16) []unix.SockFilter {
	if remotePort == 0 {
		return []unix.SockFilter{
			// [0] Load IPv4 flags + fragment offset (bytes 6..7)
			{Code: unix.BPF_LD | unix.BPF_H | unix.BPF_ABS, K: 6},
			// [1] If fragment offset != 0 (0x1fff), drop -> [6]
			{Code: unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K, Jt: 4, Jf: 0, K: 0x1fff},
			// [2] X = IPv4 header length (4 * (P[0] & 0x0f))
			{Code: unix.BPF_LDX | unix.BPF_B | unix.BPF_MSH, K: 0},
			// [3] A = TCP dstPort at [X + 2]
			{Code: unix.BPF_LD | unix.BPF_H | unix.BPF_IND, K: 2},
			// [4] If dstPort == localPort -> [5] accept, else -> [6] drop
			{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 0, Jf: 1, K: uint32(localPort)},
			// [5] Accept
			{Code: unix.BPF_RET | unix.BPF_K, K: 0xffffffff},
			// [6] Drop
			{Code: unix.BPF_RET | unix.BPF_K, K: 0},
		}
	}
	return []unix.SockFilter{
		// [0] Load IPv4 flags + fragment offset (bytes 6..7)
		{Code: unix.BPF_LD | unix.BPF_H | unix.BPF_ABS, K: 6},
		// [1] If fragment offset != 0 (0x1fff), drop -> [8]
		{Code: unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K, Jt: 6, Jf: 0, K: 0x1fff},
		// [2] X = IPv4 header length
		{Code: unix.BPF_LDX | unix.BPF_B | unix.BPF_MSH, K: 0},
		// [3] A = TCP dstPort at [X + 2]
		{Code: unix.BPF_LD | unix.BPF_H | unix.BPF_IND, K: 2},
		// [4] If dstPort == localPort -> [5], else -> [8] drop
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 0, Jf: 3, K: uint32(localPort)},
		// [5] A = TCP srcPort at [X + 0]
		{Code: unix.BPF_LD | unix.BPF_H | unix.BPF_IND, K: 0},
		// [6] If srcPort == remotePort -> [7] accept, else -> [8] drop
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 0, Jf: 1, K: uint32(remotePort)},
		// [7] Accept
		{Code: unix.BPF_RET | unix.BPF_K, K: 0xffffffff},
		// [8] Drop
		{Code: unix.BPF_RET | unix.BPF_K, K: 0},
	}
}

// buildIPv6BPF returns a classic BPF program for AF_INET6 SOCK_RAW (packet starts at TCP header offset 0).
func buildIPv6BPF(localPort, remotePort uint16) []unix.SockFilter {
	if remotePort == 0 {
		return []unix.SockFilter{
			// [0] A = TCP dstPort at [2]
			{Code: unix.BPF_LD | unix.BPF_H | unix.BPF_ABS, K: 2},
			// [1] If dstPort == localPort -> [2] accept, else -> [3] drop
			{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 0, Jf: 1, K: uint32(localPort)},
			// [2] Accept
			{Code: unix.BPF_RET | unix.BPF_K, K: 0xffffffff},
			// [3] Drop
			{Code: unix.BPF_RET | unix.BPF_K, K: 0},
		}
	}
	return []unix.SockFilter{
		// [0] A = TCP dstPort at [2]
		{Code: unix.BPF_LD | unix.BPF_H | unix.BPF_ABS, K: 2},
		// [1] If dstPort == localPort -> [2], else -> [5] drop
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 0, Jf: 3, K: uint32(localPort)},
		// [2] A = TCP srcPort at [0]
		{Code: unix.BPF_LD | unix.BPF_H | unix.BPF_ABS, K: 0},
		// [3] If srcPort == remotePort -> [4] accept, else -> [5] drop
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 0, Jf: 1, K: uint32(remotePort)},
		// [4] Accept
		{Code: unix.BPF_RET | unix.BPF_K, K: 0xffffffff},
		// [5] Drop
		{Code: unix.BPF_RET | unix.BPF_K, K: 0},
	}
}

func attachClassicBPF(fd int, filter []unix.SockFilter) error {
	if len(filter) == 0 {
		return nil
	}
	prog := unix.SockFprog{
		Len:    uint16(len(filter)),
		Filter: (*unix.SockFilter)(unsafe.Pointer(&filter[0])),
	}
	return unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &prog)
}

func wrapPermError(op string, err error) error {
	if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
		return fmt.Errorf("faketcp: %s requires root or CAP_NET_RAW capability: %w", op, err)
	}
	return fmt.Errorf("faketcp: %s: %w", op, err)
}

func isIPv6Unsupported(err error) bool {
	return errors.Is(err, unix.EAFNOSUPPORT) || errors.Is(err, unix.EPROTONOSUPPORT) || errors.Is(err, unix.EADDRNOTAVAIL)
}

func isTransientRecvError(err error) bool {
	return err == unix.EINTR ||
		err == unix.ENOBUFS ||
		err == unix.ENOMEM ||
		err == unix.ECONNREFUSED ||
		err == unix.EHOSTUNREACH ||
		err == unix.ENETUNREACH
}
