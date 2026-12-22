package faketcp

import (
	"bytes"
	"errors"
	"net"
	"net/netip"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// memWire is an in-memory packetWire with optional packet interception, drop, and delay.
type memWire struct {
	localIP   netip.Addr
	localPort uint16
	isIPv6    bool
	offload   bool

	peer *memWire

	mu       sync.Mutex
	in       chan rawPacket
	dl       time.Time
	dlCh     chan struct{}
	closed   bool
	closeCh  chan struct{}
	onWrite  func(localIP, remoteIP netip.Addr, seg []byte) bool // return false to drop
	onDrain  func()
	onRead   func()
	drainErr error
	drainCap int
	readSeen bool
	writeDel time.Duration
}

func newMemWirePair(clientIP, serverIP netip.Addr, clientPort, serverPort uint16, offload bool) (*memWire, *memWire) {
	isV6 := clientIP.Unmap().Is6()
	c := &memWire{
		localIP:   clientIP.Unmap(),
		localPort: clientPort,
		isIPv6:    isV6,
		offload:   offload,
		in:        make(chan rawPacket, 256),
		dlCh:      make(chan struct{}),
		closeCh:   make(chan struct{}),
	}
	s := &memWire{
		localIP:   serverIP.Unmap(),
		localPort: serverPort,
		isIPv6:    isV6,
		offload:   offload,
		in:        make(chan rawPacket, 256),
		dlCh:      make(chan struct{}),
		closeCh:   make(chan struct{}),
	}
	c.peer = s
	s.peer = c
	return c, s
}

func (m *memWire) ReadPacket(buf []byte) (rawPacket, error) {
	m.mu.Lock()
	if !m.readSeen {
		m.readSeen = true
		onRead := m.onRead
		m.mu.Unlock()
		if onRead != nil {
			onRead()
		}
	} else {
		m.mu.Unlock()
	}
	for {
		m.mu.Lock()
		closed := m.closed
		dl := m.dl
		dlCh := m.dlCh
		m.mu.Unlock()
		if closed {
			return rawPacket{}, net.ErrClosed
		}
		if !dl.IsZero() && !time.Now().Before(dl) {
			return rawPacket{}, os.ErrDeadlineExceeded
		}

		var timer *time.Timer
		var timerC <-chan time.Time
		if !dl.IsZero() {
			timer = time.NewTimer(time.Until(dl))
			timerC = timer.C
		}

		select {
		case pkt := <-m.in:
			if timer != nil {
				timer.Stop()
			}
			n := copy(buf, pkt.Payload)
			return rawPacket{
				LocalIP:  pkt.LocalIP,
				RemoteIP: pkt.RemoteIP,
				Payload:  buf[:n],
			}, nil
		case <-m.closeCh:
			if timer != nil {
				timer.Stop()
			}
			return rawPacket{}, net.ErrClosed
		case <-timerC:
			return rawPacket{}, os.ErrDeadlineExceeded
		case <-dlCh:
			if timer != nil {
				timer.Stop()
			}
		}
	}
}

func (m *memWire) WritePacket(localIP, remoteIP netip.Addr, tcpSegment []byte) error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return net.ErrClosed
	}
	hook := m.onWrite
	del := m.writeDel
	peer := m.peer
	m.mu.Unlock()

	cp := make([]byte, len(tcpSegment))
	copy(cp, tcpSegment)

	if hook != nil && !hook(localIP, remoteIP, cp) {
		return nil
	}

	deliver := func() {
		peer.mu.Lock()
		if peer.closed {
			peer.mu.Unlock()
			return
		}
		peer.mu.Unlock()
		pktLocal := peer.localIP
		if peer.offload {
			pktLocal = netip.Addr{}
		}
		select {
		case peer.in <- rawPacket{
			LocalIP:  pktLocal,
			RemoteIP: m.localIP,
			Payload:  cp,
		}:
		default:
		}
	}

	if del > 0 {
		go func() {
			time.Sleep(del)
			deliver()
		}()
	} else {
		deliver()
	}
	return nil
}

func (m *memWire) ChecksumOffload() bool { return m.offload }
func (m *memWire) IsIPv6() bool          { return m.isIPv6 }
func (m *memWire) LocalPort() uint16     { return m.localPort }
func (m *memWire) LocalAddr() net.Addr {
	return addrPortToUDPAddr(netip.AddrPortFrom(m.localIP, m.localPort))
}
func (m *memWire) SetWriteDeadline(time.Time) error { return nil }
func (m *memWire) SetReadBuffer(int) error          { return nil }
func (m *memWire) SetWriteBuffer(int) error         { return nil }

func (m *memWire) Drain() error {
	m.mu.Lock()
	onDrain := m.onDrain
	drainErr := m.drainErr
	drainCap := m.drainCap
	m.mu.Unlock()
	if onDrain != nil {
		onDrain()
	}
	if drainErr != nil {
		return drainErr
	}
	drained := 0
	for {
		select {
		case <-m.in:
			drained++
			if drainCap > 0 && drained >= drainCap {
				return errStartupDrainLimit
			}
		default:
			return nil
		}
	}
}

// listenWithWires is a test-only convenience wrapper around listenWithWiresE.
func listenWithWires(wires []packetWire, localAddr net.Addr, boundV4, boundV6 bool, opts Options) *fakeTCPConn {
	c, err := listenWithWiresE(wires, localAddr, boundV4, boundV6, opts)
	if err != nil {
		panic("faketcp: listenWithWires failed: " + err.Error())
	}
	return c
}

func (m *memWire) SetReadDeadline(t time.Time) error {
	m.mu.Lock()
	m.dl = t
	close(m.dlCh)
	m.dlCh = make(chan struct{})
	m.mu.Unlock()
	return nil
}

func (m *memWire) Close() error {
	m.mu.Lock()
	if !m.closed {
		m.closed = true
		close(m.closeCh)
	}
	m.mu.Unlock()
	return nil
}

func TestHandshakeAndBidirectionalData(t *testing.T) {
	cases := []struct {
		name    string
		cIP     string
		sIP     string
		offload bool
	}{
		{"IPv4", "192.0.2.10", "198.51.100.20", false},
		{"IPv6-GoChecksum", "2001:db8::1", "2001:db8::2", false},
		{"IPv6-KernelOffload", "2001:db8::1", "2001:db8::2", true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cIP := netip.MustParseAddr(tc.cIP)
			sIP := netip.MustParseAddr(tc.sIP)
			cw, sw := newMemWirePair(cIP, sIP, 40000, 443, tc.offload)

			srv := listenWithWires([]packetWire{sw}, sw.LocalAddr(), !sw.IsIPv6(), sw.IsIPv6(), Options{})
			defer srv.Close()

			cli, err := dialWithWire(cw, cIP, netip.AddrPortFrom(sIP, 443), Options{HandshakeTimeout: 2 * time.Second})
			require.NoError(t, err)
			defer cli.Close()

			// Verify BoundFamilies interface.
			v4, v6 := srv.BoundFamilies()
			assert.Equal(t, !sw.IsIPv6(), v4)
			assert.Equal(t, sw.IsIPv6(), v6)

			// Client -> Server
			payload1 := []byte("ping from client")
			n, err := cli.WriteTo(payload1, sw.LocalAddr())
			require.NoError(t, err)
			assert.Equal(t, len(payload1), n)

			buf := make([]byte, 2048)
			require.NoError(t, srv.SetReadDeadline(time.Now().Add(time.Second)))
			n, fromAddr, err := srv.ReadFrom(buf)
			require.NoError(t, err)
			assert.Equal(t, payload1, buf[:n])

			// Server -> Client
			payload2 := []byte("pong from server!")
			n, err = srv.WriteTo(payload2, fromAddr)
			require.NoError(t, err)
			assert.Equal(t, len(payload2), n)

			require.NoError(t, cli.SetReadDeadline(time.Now().Add(time.Second)))
			n, _, err = cli.ReadFrom(buf)
			require.NoError(t, err)
			assert.Equal(t, payload2, buf[:n])
		})
	}
}

func TestSYNRetryAndHandshakeTimeout(t *testing.T) {
	cIP := netip.MustParseAddr("192.0.2.1")
	sIP := netip.MustParseAddr("198.51.100.1")

	t.Run("first SYN dropped succeeds on retry", func(t *testing.T) {
		cw, sw := newMemWirePair(cIP, sIP, 40001, 443, false)
		var synCount atomic.Int32
		cw.onWrite = func(_, _ netip.Addr, seg []byte) bool {
			if len(seg) >= 14 && seg[13]&flagSYN != 0 {
				if synCount.Add(1) == 1 {
					return false // drop first SYN
				}
			}
			return true
		}

		srv := listenWithWires([]packetWire{sw}, sw.LocalAddr(), true, false, Options{})
		defer srv.Close()

		cli, err := dialWithWire(cw, cIP, netip.AddrPortFrom(sIP, 443), Options{HandshakeTimeout: 2 * time.Second})
		require.NoError(t, err)
		defer cli.Close()
		assert.GreaterOrEqual(t, synCount.Load(), int32(2))
	})

	t.Run("all SYNs dropped times out cleanly", func(t *testing.T) {
		cw, sw := newMemWirePair(cIP, sIP, 40002, 443, false)
		cw.onWrite = func(_, _ netip.Addr, _ []byte) bool { return false }
		defer sw.Close()

		_, err := dialWithWire(cw, cIP, netip.AddrPortFrom(sIP, 443), Options{HandshakeTimeout: 300 * time.Millisecond})
		require.Error(t, err)
		assert.ErrorIs(t, err, os.ErrDeadlineExceeded)
	})
}

func TestDuplicateSYNIdempotencyHighRTT(t *testing.T) {
	cIP := netip.MustParseAddr("192.0.2.2")
	sIP := netip.MustParseAddr("198.51.100.2")
	cw, sw := newMemWirePair(cIP, sIP, 40003, 443, false)

	// Delay server's SYN+ACK by 650ms (> 500ms client retry interval) so client sends a duplicate SYN
	// with the same ISN while the first SYN+ACK is still in flight.
	sw.writeDel = 650 * time.Millisecond
	var synCount atomic.Int32
	cw.onWrite = func(_, _ netip.Addr, seg []byte) bool {
		if len(seg) >= 14 && seg[13]&flagSYN != 0 {
			synCount.Add(1)
		}
		return true
	}

	srv := listenWithWires([]packetWire{sw}, sw.LocalAddr(), true, false, Options{})
	defer srv.Close()

	cli, err := dialWithWire(cw, cIP, netip.AddrPortFrom(sIP, 443), Options{HandshakeTimeout: 3 * time.Second})
	require.NoError(t, err)
	defer cli.Close()
	assert.GreaterOrEqual(t, synCount.Load(), int32(2), "expected client SYN retransmission")

	// Clear delay and verify data flows immediately without handshake deadlock.
	sw.mu.Lock()
	sw.writeDel = 0
	sw.mu.Unlock()

	msg := []byte("after high-rtt handshake")
	_, err = cli.WriteTo(msg, sw.LocalAddr())
	require.NoError(t, err)

	buf := make([]byte, 1024)
	require.NoError(t, srv.SetReadDeadline(time.Now().Add(time.Second)))
	n, _, err := srv.ReadFrom(buf)
	require.NoError(t, err)
	assert.Equal(t, msg, buf[:n])
}

func TestDelayedDuplicateSYNWhenEstablishedIgnored(t *testing.T) {
	cIP := netip.MustParseAddr("192.0.2.3")
	sIP := netip.MustParseAddr("198.51.100.3")
	cw, sw := newMemWirePair(cIP, sIP, 40004, 443, false)

	var capturedSYN []byte
	var mu sync.Mutex
	cw.onWrite = func(_, _ netip.Addr, seg []byte) bool {
		if len(seg) >= 14 && seg[13]&flagSYN != 0 {
			mu.Lock()
			if capturedSYN == nil {
				capturedSYN = append([]byte(nil), seg...)
			}
			mu.Unlock()
		}
		return true
	}

	srv := listenWithWires([]packetWire{sw}, sw.LocalAddr(), true, false, Options{})
	defer srv.Close()

	cli, err := dialWithWire(cw, cIP, netip.AddrPortFrom(sIP, 443), Options{HandshakeTimeout: 2 * time.Second})
	require.NoError(t, err)
	defer cli.Close()

	// Send first data packet to ensure server is established.
	_, err = cli.WriteTo([]byte("first"), sw.LocalAddr())
	require.NoError(t, err)
	buf := make([]byte, 1024)
	require.NoError(t, srv.SetReadDeadline(time.Now().Add(time.Second)))
	n, _, err := srv.ReadFrom(buf)
	require.NoError(t, err)
	assert.Equal(t, []byte("first"), buf[:n])

	// Replay the original SYN directly into server wire.
	require.NotNil(t, capturedSYN)
	sw.in <- rawPacket{LocalIP: sIP, RemoteIP: cIP, Payload: capturedSYN}

	// Live session must stay established and keep receiving data.
	_, err = cli.WriteTo([]byte("second"), sw.LocalAddr())
	require.NoError(t, err)
	require.NoError(t, srv.SetReadDeadline(time.Now().Add(time.Second)))
	n, _, err = srv.ReadFrom(buf)
	require.NoError(t, err)
	assert.Equal(t, []byte("second"), buf[:n])
}

func TestDroppedFinalACKPromotedByFirstDataPacket(t *testing.T) {
	cIP := netip.MustParseAddr("192.0.2.4")
	sIP := netip.MustParseAddr("198.51.100.4")
	cw, sw := newMemWirePair(cIP, sIP, 40005, 443, false)

	// Drop the client's pure ACK packet (ACK only, no PSH, no SYN).
	cw.onWrite = func(_, _ netip.Addr, seg []byte) bool {
		if len(seg) >= 14 && seg[13] == flagACK {
			return false
		}
		return true
	}

	srv := listenWithWires([]packetWire{sw}, sw.LocalAddr(), true, false, Options{})
	defer srv.Close()

	cli, err := dialWithWire(cw, cIP, netip.AddrPortFrom(sIP, 443), Options{HandshakeTimeout: 2 * time.Second})
	require.NoError(t, err)
	defer cli.Close()

	// First PSH+ACK carrying payload must promote server session to established and deliver payload.
	msg := []byte("first payload after dropped ACK")
	_, err = cli.WriteTo(msg, sw.LocalAddr())
	require.NoError(t, err)

	buf := make([]byte, 1024)
	require.NoError(t, srv.SetReadDeadline(time.Now().Add(time.Second)))
	n, _, err := srv.ReadFrom(buf)
	require.NoError(t, err)
	assert.Equal(t, msg, buf[:n])
}

func TestSeqProgressionWrapAroundAndOutOfOrderAck(t *testing.T) {
	cIP := netip.MustParseAddr("192.0.2.5")
	sIP := netip.MustParseAddr("198.51.100.5")
	cw, sw := newMemWirePair(cIP, sIP, 40006, 443, false)

	srv := listenWithWires([]packetWire{sw}, sw.LocalAddr(), true, false, Options{})
	defer srv.Close()

	cli, err := dialWithWire(cw, cIP, netip.AddrPortFrom(sIP, 443), Options{HandshakeTimeout: 2 * time.Second})
	require.NoError(t, err)
	defer cli.Close()

	// Force client localSeq near uint32 max to exercise wrap-around.
	cli.clientSession.mu.Lock()
	cli.clientSession.localSeq = 0xfffffff8
	cli.clientSession.mu.Unlock()

	srvKey := sessionKey{localIP: sIP, remote: netip.AddrPortFrom(cIP, 40006)}
	srv.sessionsMu.RLock()
	srvSess := srv.sessions[srvKey]
	srv.sessionsMu.RUnlock()
	require.NotNil(t, srvSess)

	srvSess.mu.Lock()
	srvSess.ackNum = 0xfffffff8
	srvSess.state = stateEstablished
	srvSess.mu.Unlock()

	// Capture two consecutive client packets and deliver them out of order (pkt2 then pkt1).
	var pkts [][]byte
	var mu sync.Mutex
	cw.onWrite = func(_, _ netip.Addr, seg []byte) bool {
		if len(seg) >= 14 && seg[13]&flagPSH != 0 {
			mu.Lock()
			pkts = append(pkts, append([]byte(nil), seg...))
			mu.Unlock()
			return false
		}
		return true
	}

	_, err = cli.WriteTo([]byte("0123456789"), sw.LocalAddr()) // seq=0xfffffff8, len=10 -> end=0x00000002
	require.NoError(t, err)
	_, err = cli.WriteTo([]byte("abcdefghij"), sw.LocalAddr()) // seq=0x00000002, len=10 -> end=0x0000000c
	require.NoError(t, err)

	mu.Lock()
	require.Len(t, pkts, 2)
	p1, p2 := pkts[0], pkts[1]
	mu.Unlock()

	// Deliver p2 first (wraps across uint32 boundary), then older p1.
	sw.in <- rawPacket{LocalIP: sIP, RemoteIP: cIP, Payload: p2}
	sw.in <- rawPacket{LocalIP: sIP, RemoteIP: cIP, Payload: p1}

	buf := make([]byte, 1024)
	require.NoError(t, srv.SetReadDeadline(time.Now().Add(time.Second)))
	n1, _, err := srv.ReadFrom(buf)
	require.NoError(t, err)
	assert.Equal(t, []byte("abcdefghij"), buf[:n1])
	n2, _, err := srv.ReadFrom(buf)
	require.NoError(t, err)
	assert.Equal(t, []byte("0123456789"), buf[:n2])

	// Server ackNum must remain 0x0000000c and NOT regress to 0x00000002.
	srvSess.mu.Lock()
	gotAck := srvSess.ackNum
	srvSess.mu.Unlock()
	assert.Equal(t, uint32(0x0000000c), gotAck)
}

func TestSpoofedRSTAndFINResilienceAndReconnect(t *testing.T) {
	cIP := netip.MustParseAddr("192.0.2.6")
	sIP := netip.MustParseAddr("198.51.100.6")
	cw, sw := newMemWirePair(cIP, sIP, 40007, 443, false)

	srv := listenWithWires([]packetWire{sw}, sw.LocalAddr(), true, false, Options{})
	defer srv.Close()

	cli, err := dialWithWire(cw, cIP, netip.AddrPortFrom(sIP, 443), Options{HandshakeTimeout: 2 * time.Second})
	require.NoError(t, err)

	// Send spoofed RST and spoofed FIN (deterministically outside finAckWindow) to server; session must survive.
	srvKey := sessionKey{localIP: sIP, remote: netip.AddrPortFrom(cIP, 40007)}
	srv.sessionsMu.RLock()
	srvSess := srv.sessions[srvKey]
	srv.sessionsMu.RUnlock()
	require.NotNil(t, srvSess)
	srvSess.mu.Lock()
	badAck := srvSess.localSeq - (finAckWindow + 0x10000)
	srvSess.mu.Unlock()

	tmp := make([]byte, packetBufSize)
	rstRaw, err := encodeSegment(tmp, tcpSegment{
		SrcPort: 40007, DstPort: 443, Seq: 999, Flags: flagRST,
	}, cIP, sIP, false, false)
	require.NoError(t, err)
	sw.in <- rawPacket{LocalIP: sIP, RemoteIP: cIP, Payload: append([]byte(nil), rstRaw...)}

	badFinRaw, err := encodeSegment(tmp, tcpSegment{
		SrcPort: 40007, DstPort: 443, Seq: 999, Ack: badAck, Flags: flagFIN | flagACK,
	}, cIP, sIP, false, false)
	require.NoError(t, err)
	sw.in <- rawPacket{LocalIP: sIP, RemoteIP: cIP, Payload: append([]byte(nil), badFinRaw...)}

	// Verify connection still works after spoofed RST/FIN.
	_, err = cli.WriteTo([]byte("still alive"), sw.LocalAddr())
	require.NoError(t, err)
	buf := make([]byte, 1024)
	require.NoError(t, srv.SetReadDeadline(time.Now().Add(time.Second)))
	n, _, err := srv.ReadFrom(buf)
	require.NoError(t, err)
	assert.Equal(t, []byte("still alive"), buf[:n])

	// Closing client sends valid FIN|ACK and removes server session.
	require.NoError(t, cli.Close())
	require.Eventually(t, func() bool {
		srv.sessionsMu.RLock()
		defer srv.sessionsMu.RUnlock()
		return len(srv.sessions) == 0
	}, time.Second, 10*time.Millisecond)

	// Reconnect from the exact same 4-tuple (same client port) with a brand new ISN.
	cw2 := &memWire{
		localIP: cIP, localPort: 40007, in: make(chan rawPacket, 256),
		dlCh: make(chan struct{}), closeCh: make(chan struct{}), peer: sw,
	}
	sw.mu.Lock()
	sw.peer = cw2
	sw.mu.Unlock()

	cli2, err := dialWithWire(cw2, cIP, netip.AddrPortFrom(sIP, 443), Options{HandshakeTimeout: 2 * time.Second})
	require.NoError(t, err)
	defer cli2.Close()

	_, err = cli2.WriteTo([]byte("reconnected"), sw.LocalAddr())
	require.NoError(t, err)
	require.NoError(t, srv.SetReadDeadline(time.Now().Add(time.Second)))
	n, _, err = srv.ReadFrom(buf)
	require.NoError(t, err)
	assert.Equal(t, []byte("reconnected"), buf[:n])
}

func TestServerHalfOpenCapAndSessionGC(t *testing.T) {
	cIP := netip.MustParseAddr("192.0.2.7")
	sIP := netip.MustParseAddr("198.51.100.7")
	cw, sw := newMemWirePair(cIP, sIP, 40008, 443, false)
	defer cw.Close()

	srv := listenWithWires([]packetWire{sw}, sw.LocalAddr(), true, false, Options{
		IdleTimeout:     120 * time.Millisecond,
		halfOpenTimeout: 60 * time.Millisecond,
		gcInterval:      25 * time.Millisecond,
		maxHalfOpen:     2,
	})
	defer srv.Close()

	// Send 3 SYNs from 3 different ports; only 2 half-open sessions may be admitted.
	tmp := make([]byte, packetBufSize)
	for port := uint16(50001); port <= 50003; port++ {
		raw, err := encodeSegment(tmp, tcpSegment{
			SrcPort: port, DstPort: 443, Seq: uint32(port), Flags: flagSYN,
		}, cIP, sIP, false, false)
		require.NoError(t, err)
		sw.in <- rawPacket{LocalIP: sIP, RemoteIP: cIP, Payload: append([]byte(nil), raw...)}
	}

	require.Eventually(t, func() bool {
		srv.sessionsMu.RLock()
		defer srv.sessionsMu.RUnlock()
		return len(srv.sessions) == 2 && srv.halfOpenCount.Load() == 2
	}, time.Second, 5*time.Millisecond)

	// Wait for half-open GC to evict both and drop halfOpenCount back to 0.
	require.Eventually(t, func() bool {
		srv.sessionsMu.RLock()
		defer srv.sessionsMu.RUnlock()
		return len(srv.sessions) == 0 && srv.halfOpenCount.Load() == 0
	}, time.Second, 10*time.Millisecond)
}

func TestDeadlineQueueFullAndNoGoroutineLeak(t *testing.T) {
	// Stabilize baseline goroutine count.
	runtime.GC()
	time.Sleep(20 * time.Millisecond)
	baseGoroutines := runtime.NumGoroutine()

	cIP := netip.MustParseAddr("192.0.2.8")
	sIP := netip.MustParseAddr("198.51.100.8")
	cw, sw := newMemWirePair(cIP, sIP, 40009, 443, false)

	srv := listenWithWires([]packetWire{sw}, sw.LocalAddr(), true, false, Options{
		gcInterval: 50 * time.Millisecond,
	})
	cli, err := dialWithWire(cw, cIP, netip.AddrPortFrom(sIP, 443), Options{HandshakeTimeout: 2 * time.Second})
	require.NoError(t, err)

	// Test SetReadDeadline dynamically unblocking a blocked ReadFrom.
	readErrCh := make(chan error, 1)
	go func() {
		buf := make([]byte, 64)
		_, _, rerr := srv.ReadFrom(buf)
		readErrCh <- rerr
	}()
	time.Sleep(30 * time.Millisecond)
	require.NoError(t, srv.SetReadDeadline(time.Now().Add(10*time.Millisecond)))
	assert.ErrorIs(t, <-readErrCh, os.ErrDeadlineExceeded)

	// Flood more than defaultRecvQueueSize packets without reading; Close must not deadlock.
	payload := bytes.Repeat([]byte("x"), 64)
	for range defaultRecvQueueSize + 128 {
		_, err := cli.WriteTo(payload, sw.LocalAddr())
		require.NoError(t, err)
	}
	time.Sleep(30 * time.Millisecond)

	require.NoError(t, cli.Close())
	require.NoError(t, srv.Close())

	// Writing to closed conn must fail cleanly.
	_, err = cli.WriteTo([]byte("after close"), sw.LocalAddr())
	assert.ErrorIs(t, err, net.ErrClosed)

	// Verify goroutines return to baseline (no leaks).
	require.Eventually(t, func() bool {
		runtime.GC()
		return runtime.NumGoroutine() <= baseGoroutines+1
	}, 2*time.Second, 20*time.Millisecond)
}

type failingWire struct {
	*memWire
	injectErr   chan error
	writeDeadln atomic.Int64
}

func (f *failingWire) ReadPacket(buf []byte) (rawPacket, error) {
	if f.injectErr != nil {
		select {
		case err := <-f.injectErr:
			return rawPacket{}, err
		default:
		}
	}
	return f.memWire.ReadPacket(buf)
}

func (f *failingWire) SetWriteDeadline(t time.Time) error {
	if t.IsZero() {
		f.writeDeadln.Store(0)
	} else {
		f.writeDeadln.Store(t.UnixNano())
	}
	return nil
}

func TestReadLoopFatalErrorPropagatesAndCloseDoesNotDeadlock(t *testing.T) {
	cIP := netip.MustParseAddr("192.0.2.20")
	sIP := netip.MustParseAddr("198.51.100.20")
	cw, swBase := newMemWirePair(cIP, sIP, 40020, 443, false)
	defer cw.Close()

	sw := &failingWire{memWire: swBase, injectErr: make(chan error, 1)}
	srv := listenWithWires([]packetWire{sw}, sw.LocalAddr(), true, false, Options{})
	defer srv.Close()

	errCh := make(chan error, 1)
	go func() {
		buf := make([]byte, 128)
		_, _, err := srv.ReadFrom(buf)
		errCh <- err
	}()

	// Wait briefly so ReadFrom is blocked in select, then inject fatal wire error
	// and expire memWire's read deadline so readLoop wakes and observes boom.
	time.Sleep(20 * time.Millisecond)
	boom := errors.New("injected fatal socket failure")
	sw.injectErr <- boom
	require.NoError(t, swBase.SetReadDeadline(time.Now().Add(-time.Millisecond)))

	assert.ErrorIs(t, <-errCh, boom)

	_, werr := srv.WriteTo([]byte("x"), addrPortToUDPAddr(netip.AddrPortFrom(cIP, 40020)))
	assert.ErrorIs(t, werr, boom)

	require.NoError(t, srv.Close())
}

func TestSpoofedLargeSeqJumpIgnored(t *testing.T) {
	cIP := netip.MustParseAddr("192.0.2.21")
	sIP := netip.MustParseAddr("198.51.100.21")
	cw, sw := newMemWirePair(cIP, sIP, 40021, 443, false)

	srv := listenWithWires([]packetWire{sw}, sw.LocalAddr(), true, false, Options{})
	defer srv.Close()

	cli, err := dialWithWire(cw, cIP, netip.AddrPortFrom(sIP, 443), Options{HandshakeTimeout: 2 * time.Second})
	require.NoError(t, err)
	defer cli.Close()

	srvKey := sessionKey{localIP: sIP, remote: netip.AddrPortFrom(cIP, 40021)}
	srv.sessionsMu.RLock()
	srvSess := srv.sessions[srvKey]
	srv.sessionsMu.RUnlock()
	require.NotNil(t, srvSess)

	srvSess.mu.Lock()
	origAck := srvSess.ackNum
	srvSess.mu.Unlock()

	// Inject spoofed packet with +0x70000000 sequence jump.
	tmp := make([]byte, packetBufSize)
	spoofRaw, err := encodeSegment(tmp, tcpSegment{
		SrcPort: 40021,
		DstPort: 443,
		Seq:     origAck + 0x70000000,
		Ack:     1,
		Flags:   flagPSH | flagACK,
		Payload: []byte("spoof"),
	}, cIP, sIP, false, false)
	require.NoError(t, err)
	sw.in <- rawPacket{LocalIP: sIP, RemoteIP: cIP, Payload: append([]byte(nil), spoofRaw...)}

	// Valid packet afterwards must still work and server ackNum must remain sane.
	_, err = cli.WriteTo([]byte("legit"), sw.LocalAddr())
	require.NoError(t, err)

	buf := make([]byte, 256)
	require.NoError(t, srv.SetReadDeadline(time.Now().Add(time.Second)))
	n, _, err := srv.ReadFrom(buf)
	require.NoError(t, err)
	assert.Equal(t, []byte("legit"), buf[:n])

	srvSess.mu.Lock()
	gotAck := srvSess.ackNum
	srvSess.mu.Unlock()
	assert.Equal(t, origAck+uint32(len("legit")), gotAck)
}

func TestServerMaxSessionsCap(t *testing.T) {
	cIP := netip.MustParseAddr("192.0.2.22")
	sIP := netip.MustParseAddr("198.51.100.22")
	cw, sw := newMemWirePair(cIP, sIP, 40022, 443, false)
	defer cw.Close()

	srv := listenWithWires([]packetWire{sw}, sw.LocalAddr(), true, false, Options{
		MaxSessions: 2,
	})
	defer srv.Close()

	tmp := make([]byte, packetBufSize)
	for port := uint16(51001); port <= 51004; port++ {
		raw, err := encodeSegment(tmp, tcpSegment{
			SrcPort: port, DstPort: 443, Seq: uint32(port), Flags: flagSYN,
		}, cIP, sIP, false, false)
		require.NoError(t, err)
		sw.in <- rawPacket{LocalIP: sIP, RemoteIP: cIP, Payload: append([]byte(nil), raw...)}
	}

	require.Eventually(t, func() bool {
		srv.sessionsMu.RLock()
		defer srv.sessionsMu.RUnlock()
		return len(srv.sessions) == 2
	}, time.Second, 5*time.Millisecond)
}

func TestBlindSYNProtectsEstablishedSessionUntilHandshakeCompletes(t *testing.T) {
	cIP := netip.MustParseAddr("192.0.2.23")
	sIP := netip.MustParseAddr("198.51.100.23")
	cw, sw := newMemWirePair(cIP, sIP, 40023, 443, false)

	srv := listenWithWires([]packetWire{sw}, sw.LocalAddr(), true, false, Options{})
	defer srv.Close()

	cli, err := dialWithWire(cw, cIP, netip.AddrPortFrom(sIP, 443), Options{HandshakeTimeout: 2 * time.Second})
	require.NoError(t, err)

	// Blind spoofed SYN from the same 4-tuple with a different ISN must NOT tear down cli's session.
	tmp := make([]byte, packetBufSize)
	spoofSYN, err := encodeSegment(tmp, tcpSegment{
		SrcPort: 40023, DstPort: 443, Seq: 0x12345678, Flags: flagSYN,
	}, cIP, sIP, false, false)
	require.NoError(t, err)
	sw.in <- rawPacket{LocalIP: sIP, RemoteIP: cIP, Payload: append([]byte(nil), spoofSYN...)}

	// Original established session still exchanges data cleanly.
	_, err = cli.WriteTo([]byte("before-real-reconnect"), sw.LocalAddr())
	require.NoError(t, err)
	buf := make([]byte, 256)
	require.NoError(t, srv.SetReadDeadline(time.Now().Add(time.Second)))
	n, addr, err := srv.ReadFrom(buf)
	require.NoError(t, err)
	assert.Equal(t, []byte("before-real-reconnect"), buf[:n])
	_, err = srv.WriteTo([]byte("reply-to-old"), addr)
	require.NoError(t, err)
	require.NoError(t, cli.SetReadDeadline(time.Now().Add(time.Second)))
	n, _, err = cli.ReadFrom(buf)
	require.NoError(t, err)
	assert.Equal(t, []byte("reply-to-old"), buf[:n])
	_ = cli.Close()

	// Now perform a legitimate full 3-way handshake from the same 4-tuple (even without FIN having arrived).
	cw2 := &memWire{
		localIP: cIP, localPort: 40023, in: make(chan rawPacket, 256),
		dlCh: make(chan struct{}), closeCh: make(chan struct{}), peer: sw,
	}
	sw.mu.Lock()
	sw.peer = cw2
	sw.mu.Unlock()

	cli2, err := dialWithWire(cw2, cIP, netip.AddrPortFrom(sIP, 443), Options{HandshakeTimeout: 2 * time.Second})
	require.NoError(t, err)
	defer cli2.Close()

	_, err = cli2.WriteTo([]byte("promoted"), sw.LocalAddr())
	require.NoError(t, err)
	require.NoError(t, srv.SetReadDeadline(time.Now().Add(time.Second)))
	n, _, err = srv.ReadFrom(buf)
	require.NoError(t, err)
	assert.Equal(t, []byte("promoted"), buf[:n])
}

func TestHandshakeAndCloseWriteDeadlines(t *testing.T) {
	cIP := netip.MustParseAddr("192.0.2.24")
	sIP := netip.MustParseAddr("198.51.100.24")
	cwBase, sw := newMemWirePair(cIP, sIP, 40024, 443, false)
	cw := &failingWire{memWire: cwBase}

	srv := listenWithWires([]packetWire{sw}, sw.LocalAddr(), true, false, Options{})
	defer srv.Close()

	cli, err := dialWithWire(cw, cIP, netip.AddrPortFrom(sIP, 443), Options{HandshakeTimeout: 2 * time.Second})
	require.NoError(t, err)

	// After dialWithWire finishes, write deadline must have been cleared (0).
	assert.Equal(t, int64(0), cw.writeDeadln.Load())

	// Closing client must set a bounded write deadline for best-effort FIN|ACK.
	require.NoError(t, cli.Close())
	assert.NotEqual(t, int64(0), cw.writeDeadln.Load())
}

func TestWriteToSkipsNonEstablishedSession(t *testing.T) {
	cIP := netip.MustParseAddr("192.0.2.25")
	sIP := netip.MustParseAddr("198.51.100.25")
	cw, sw := newMemWirePair(cIP, sIP, 40025, 443, false)
	defer cw.Close()

	var sentData bool
	sw.onWrite = func(_, _ netip.Addr, seg []byte) bool {
		if len(seg) >= 14 && seg[13]&flagPSH != 0 {
			sentData = true
		}
		return true
	}

	srv := listenWithWires([]packetWire{sw}, sw.LocalAddr(), true, false, Options{})
	defer srv.Close()

	// Insert half-open SYN only (not established).
	tmp := make([]byte, packetBufSize)
	synRaw, err := encodeSegment(tmp, tcpSegment{
		SrcPort: 40025, DstPort: 443, Seq: 123, Flags: flagSYN,
	}, cIP, sIP, false, false)
	require.NoError(t, err)
	sw.in <- rawPacket{LocalIP: sIP, RemoteIP: cIP, Payload: append([]byte(nil), synRaw...)}

	key := sessionKey{localIP: sIP, remote: netip.AddrPortFrom(cIP, 40025)}
	require.Eventually(t, func() bool {
		srv.sessionsMu.RLock()
		defer srv.sessionsMu.RUnlock()
		return srv.sessions[key] != nil
	}, time.Second, 5*time.Millisecond)

	n, err := srv.WriteTo([]byte("should not send"), &sessionAddr{localIP: sIP, remote: netip.AddrPortFrom(cIP, 40025)})
	require.NoError(t, err)
	assert.Equal(t, len("should not send"), n)
	assert.False(t, sentData)
}

func TestServerMultiLocalIPSessionIsolation(t *testing.T) {
	cIP := netip.MustParseAddr("192.0.2.26")
	sIP1 := netip.MustParseAddr("198.51.100.26")
	sIP2 := netip.MustParseAddr("198.51.100.27")

	// Server wildcard wire receiving traffic destined to both sIP1 and sIP2 from the same client 40026.
	sw := &memWire{
		localIP: netip.IPv4Unspecified(), localPort: 443,
		in: make(chan rawPacket, 256), dlCh: make(chan struct{}), closeCh: make(chan struct{}),
	}
	var repliedLocalIPs []netip.Addr
	var mu sync.Mutex
	sw.onWrite = func(localIP, _ netip.Addr, seg []byte) bool {
		if len(seg) >= 14 && seg[13]&flagPSH != 0 {
			mu.Lock()
			repliedLocalIPs = append(repliedLocalIPs, localIP)
			mu.Unlock()
		}
		return false
	}

	srv := listenWithWires([]packetWire{sw}, sw.LocalAddr(), true, false, Options{})
	defer srv.Close()

	// Complete two separate handshakes from same client IP:port to two different server local IPs.
	tmp := make([]byte, packetBufSize)
	for i, dst := range []netip.Addr{sIP1, sIP2} {
		isn := uint32(1000 * (i + 1))
		synRaw, err := encodeSegment(tmp, tcpSegment{
			SrcPort: 40026, DstPort: 443, Seq: isn, Flags: flagSYN,
		}, cIP, dst, false, false)
		require.NoError(t, err)
		sw.in <- rawPacket{LocalIP: dst, RemoteIP: cIP, Payload: append([]byte(nil), synRaw...)}

		key := sessionKey{localIP: dst, remote: netip.AddrPortFrom(cIP, 40026)}
		require.Eventually(t, func() bool {
			srv.sessionsMu.RLock()
			defer srv.sessionsMu.RUnlock()
			return srv.sessions[key] != nil
		}, time.Second, 5*time.Millisecond)

		srv.sessionsMu.RLock()
		sess := srv.sessions[key]
		srv.sessionsMu.RUnlock()
		sess.mu.Lock()
		srvSeq := sess.localSeq
		sess.mu.Unlock()

		ackData, err := encodeSegment(tmp, tcpSegment{
			SrcPort: 40026, DstPort: 443, Seq: isn + 1, Ack: srvSeq,
			Flags: flagPSH | flagACK, Payload: []byte(dst.String()),
		}, cIP, dst, false, false)
		require.NoError(t, err)
		sw.in <- rawPacket{LocalIP: dst, RemoteIP: cIP, Payload: append([]byte(nil), ackData...)}
	}

	buf := make([]byte, 256)
	require.NoError(t, srv.SetReadDeadline(time.Now().Add(time.Second)))
	for range 2 {
		n, addr, err := srv.ReadFrom(buf)
		require.NoError(t, err)
		_, err = srv.WriteTo(buf[:n], addr)
		require.NoError(t, err)
	}

	mu.Lock()
	defer mu.Unlock()
	assert.ElementsMatch(t, []netip.Addr{sIP1, sIP2}, repliedLocalIPs)
}

func TestServerListenBeforeStartOrderingAndDrain(t *testing.T) {
	t.Run("runs BeforeStart then Drain then ReadPacket and ignores stale SYN", func(t *testing.T) {
		cIP := netip.MustParseAddr("192.0.2.80")
		sIP := netip.MustParseAddr("198.51.100.80")
		cw, sw := newMemWirePair(cIP, sIP, 40080, 443, false)

		var synAckCount atomic.Int32
		sw.mu.Lock()
		sw.onWrite = func(_, _ netip.Addr, seg []byte) bool {
			parsed, err := decodeSegment(seg, sIP, cIP, false)
			if err == nil && parsed.Flags&(flagSYN|flagACK) == (flagSYN|flagACK) {
				synAckCount.Add(1)
			}
			return true
		}
		sw.mu.Unlock()

		var tmp [128]byte
		staleSYN, err := encodeSegment(tmp[:], tcpSegment{
			SrcPort: 40080,
			DstPort: 443,
			Seq:     0x11223344,
			Flags:   flagSYN,
			Window:  defaultWindow,
			TSval:   123,
		}, cIP, sIP, false, false)
		require.NoError(t, err)

		var eventsMu sync.Mutex
		var events []string
		record := func(e string) {
			eventsMu.Lock()
			events = append(events, e)
			eventsMu.Unlock()
		}
		firstReadDone := make(chan struct{})
		sw.mu.Lock()
		sw.onDrain = func() {
			record("drain")
		}
		sw.onRead = func() {
			record("readPacket")
			close(firstReadDone)
		}
		sw.mu.Unlock()

		srv, err := listenWithWiresE([]packetWire{sw}, sw.LocalAddr(), true, false, Options{
			BeforeStart: func(info BoundInfo) error {
				record("beforeStart")
				assert.Equal(t, sw.LocalAddr(), info.LocalAddr)
				assert.True(t, info.IPv4)
				assert.False(t, info.IPv6)

				// Inject a stale SYN before start; it must be drained before readLoop runs.
				sw.in <- rawPacket{
					LocalIP:  sIP,
					RemoteIP: cIP,
					Payload:  append([]byte(nil), staleSYN...),
				}
				return nil
			},
		})
		require.NoError(t, err)
		defer srv.Close()

		select {
		case <-firstReadDone:
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for server readLoop to begin")
		}

		eventsMu.Lock()
		assert.Equal(t, []string{"beforeStart", "drain", "readPacket"}, events)
		eventsMu.Unlock()
		assert.Empty(t, sw.in, "stale SYN queued before start must be drained")
		assert.Zero(t, synAckCount.Load(), "stale SYN must not produce SYN|ACK")

		// A fresh handshake after startup must succeed normally.
		cli, err := dialWithWire(cw, cIP, netip.AddrPortFrom(sIP, 443), Options{HandshakeTimeout: time.Second})
		require.NoError(t, err)
		defer cli.Close()
		assert.Equal(t, int32(1), synAckCount.Load())
	})

	t.Run("BeforeStart error closes all wires without starting loops", func(t *testing.T) {
		cIP := netip.MustParseAddr("192.0.2.81")
		sIP := netip.MustParseAddr("198.51.100.81")
		_, sw1 := newMemWirePair(cIP, sIP, 40081, 443, false)
		_, sw2 := newMemWirePair(netip.MustParseAddr("2001:db8::81"), netip.MustParseAddr("2001:db8::1"), 40081, 443, true)

		wantErr := errors.New("firewall setup failed")
		srv, err := listenWithWiresE([]packetWire{sw1, sw2}, sw1.LocalAddr(), true, true, Options{
			BeforeStart: func(BoundInfo) error {
				return wantErr
			},
		})
		assert.Nil(t, srv)
		assert.ErrorIs(t, err, wantErr)

		for _, w := range []*memWire{sw1, sw2} {
			w.mu.Lock()
			assert.True(t, w.closed)
			assert.False(t, w.readSeen)
			w.mu.Unlock()
		}
	})

	t.Run("Drain error and drain limit close all wires and fail Listen", func(t *testing.T) {
		cIP := netip.MustParseAddr("192.0.2.82")
		sIP := netip.MustParseAddr("198.51.100.82")

		t.Run("arbitrary drain error", func(t *testing.T) {
			_, sw1 := newMemWirePair(cIP, sIP, 40082, 443, false)
			_, sw2 := newMemWirePair(netip.MustParseAddr("2001:db8::82"), netip.MustParseAddr("2001:db8::1"), 40082, 443, true)
			wantErr := errors.New("drain failed")
			sw1.drainErr = wantErr

			srv, err := listenWithWiresE([]packetWire{sw1, sw2}, sw1.LocalAddr(), true, true, Options{})
			assert.Nil(t, srv)
			assert.ErrorIs(t, err, wantErr)
			for _, w := range []*memWire{sw1, sw2} {
				w.mu.Lock()
				assert.True(t, w.closed)
				assert.False(t, w.readSeen)
				w.mu.Unlock()
			}
		})

		t.Run("drain limit exceeded", func(t *testing.T) {
			_, sw := newMemWirePair(cIP, sIP, 40083, 443, false)
			sw.drainCap = 2
			sw.in <- rawPacket{LocalIP: sIP, RemoteIP: cIP, Payload: []byte{1}}
			sw.in <- rawPacket{LocalIP: sIP, RemoteIP: cIP, Payload: []byte{2}}
			sw.in <- rawPacket{LocalIP: sIP, RemoteIP: cIP, Payload: []byte{3}}

			srv, err := listenWithWiresE([]packetWire{sw}, sw.LocalAddr(), true, false, Options{})
			assert.Nil(t, srv)
			assert.ErrorIs(t, err, errStartupDrainLimit)
			sw.mu.Lock()
			assert.True(t, sw.closed)
			assert.False(t, sw.readSeen)
			sw.mu.Unlock()
		})
	})

	t.Run("BeforeStart panic still closes all wires", func(t *testing.T) {
		cIP := netip.MustParseAddr("192.0.2.84")
		sIP := netip.MustParseAddr("198.51.100.84")
		_, sw1 := newMemWirePair(cIP, sIP, 40084, 443, false)
		_, sw2 := newMemWirePair(netip.MustParseAddr("2001:db8::84"), netip.MustParseAddr("2001:db8::1"), 40084, 443, true)

		assert.PanicsWithValue(t, "boom", func() {
			_, _ = listenWithWiresE([]packetWire{sw1, sw2}, sw1.LocalAddr(), true, true, Options{
				BeforeStart: func(BoundInfo) error {
					panic("boom")
				},
			})
		})
		for _, w := range []*memWire{sw1, sw2} {
			w.mu.Lock()
			assert.True(t, w.closed)
			assert.False(t, w.readSeen)
			w.mu.Unlock()
		}
	})
}

func TestPacketConnWrappersReturnUntypedNilOnError(t *testing.T) {
	t.Run("listen wrapper on BeforeStart error", func(t *testing.T) {
		cIP := netip.MustParseAddr("192.0.2.90")
		sIP := netip.MustParseAddr("198.51.100.90")
		_, sw := newMemWirePair(cIP, sIP, 40090, 443, false)
		wantErr := errors.New("before start boom")

		conn, err := listenPacketConnWithWires([]packetWire{sw}, sw.LocalAddr(), true, false, Options{
			BeforeStart: func(BoundInfo) error { return wantErr },
		})
		require.ErrorIs(t, err, wantErr)
		require.True(t, conn == nil, "returned net.PacketConn must be untyped nil, got %T", conn)
	})

	t.Run("listen wrapper on Drain error", func(t *testing.T) {
		cIP := netip.MustParseAddr("192.0.2.91")
		sIP := netip.MustParseAddr("198.51.100.91")
		_, sw := newMemWirePair(cIP, sIP, 40091, 443, false)
		wantErr := errors.New("drain boom")
		sw.drainErr = wantErr

		conn, err := listenPacketConnWithWires([]packetWire{sw}, sw.LocalAddr(), true, false, Options{})
		require.ErrorIs(t, err, wantErr)
		require.True(t, conn == nil, "returned net.PacketConn must be untyped nil, got %T", conn)
	})

	t.Run("dial wrapper on handshake timeout", func(t *testing.T) {
		cIP := netip.MustParseAddr("192.0.2.92")
		sIP := netip.MustParseAddr("198.51.100.92")
		cw, _ := newMemWirePair(cIP, sIP, 40092, 443, false)
		cw.mu.Lock()
		cw.onWrite = func(_, _ netip.Addr, _ []byte) bool { return false }
		cw.mu.Unlock()

		conn, err := dialPacketConnWithWire(cw, cIP, netip.AddrPortFrom(sIP, 443), Options{
			HandshakeTimeout: 100 * time.Millisecond,
		})
		require.ErrorIs(t, err, os.ErrDeadlineExceeded)
		require.True(t, conn == nil, "returned net.PacketConn must be untyped nil, got %T", conn)
	})
}
