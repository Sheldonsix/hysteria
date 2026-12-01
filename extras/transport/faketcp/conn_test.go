package faketcp

import (
	"bytes"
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

func (m *memWire) ChecksumOffload() bool         { return m.offload }
func (m *memWire) IsIPv6() bool                  { return m.isIPv6 }
func (m *memWire) LocalPort() uint16             { return m.localPort }
func (m *memWire) LocalAddr() net.Addr           { return addrPortToUDPAddr(netip.AddrPortFrom(m.localIP, m.localPort)) }
func (m *memWire) SetWriteDeadline(time.Time) error { return nil }
func (m *memWire) SetReadBuffer(int) error       { return nil }
func (m *memWire) SetWriteBuffer(int) error      { return nil }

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

	srvKey := netip.AddrPortFrom(cIP, 40006)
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

	// Send spoofed RST and spoofed FIN (bad Ack) to server; session must survive.
	tmp := make([]byte, packetBufSize)
	rstRaw, err := encodeSegment(tmp, tcpSegment{
		SrcPort: 40007, DstPort: 443, Seq: 999, Flags: flagRST,
	}, cIP, sIP, false, false)
	require.NoError(t, err)
	sw.in <- rawPacket{LocalIP: sIP, RemoteIP: cIP, Payload: append([]byte(nil), rstRaw...)}

	badFinRaw, err := encodeSegment(tmp, tcpSegment{
		SrcPort: 40007, DstPort: 443, Seq: 999, Ack: 0xdeadbeef, Flags: flagFIN | flagACK,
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
