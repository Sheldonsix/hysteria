package faketcp

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

type queuedPacket struct {
	buf  []byte
	n    int
	addr net.Addr
}

type fakeTCPConn struct {
	isServer bool
	wires    []packetWire
	boundV4  bool
	boundV6  bool
	local    net.Addr

	idleTimeout     time.Duration
	halfOpenTimeout time.Duration
	gcInterval      time.Duration
	maxHalfOpen     int
	maxSessions     int

	// Client-only single session.
	clientSession *session

	// Server-only session table keyed by normalized (localIP, remote AddrPort).
	sessionsMu      sync.RWMutex
	sessions        map[sessionKey]*session
	pendingSessions map[sessionKey]*session
	halfOpenCount   atomic.Int64

	recvQueue chan queuedPacket
	bufPool   sync.Pool

	deadlineMu   sync.Mutex
	readDeadline time.Time
	deadlineCh   chan struct{}

	fatalOnce sync.Once
	fatalMu   sync.Mutex
	fatalErr  error
	fatalCh   chan struct{}

	closeOnce sync.Once
	closeChan chan struct{}
	wg        sync.WaitGroup
}

func newBaseConn(isServer bool, wires []packetWire, local net.Addr, boundV4, boundV6 bool, opts Options) *fakeTCPConn {
	opts = opts.withDefaults()
	c := &fakeTCPConn{
		isServer:        isServer,
		wires:           wires,
		boundV4:         boundV4,
		boundV6:         boundV6,
		local:           local,
		idleTimeout:     opts.IdleTimeout,
		halfOpenTimeout: opts.halfOpenTimeout,
		gcInterval:      opts.gcInterval,
		maxHalfOpen:     opts.maxHalfOpen,
		maxSessions:     opts.MaxSessions,
		recvQueue:       make(chan queuedPacket, defaultRecvQueueSize),
		deadlineCh:      make(chan struct{}),
		fatalCh:         make(chan struct{}),
		closeChan:       make(chan struct{}),
		bufPool: sync.Pool{
			New: func() any {
				return make([]byte, packetBufSize)
			},
		},
	}
	if isServer {
		c.sessions = make(map[sessionKey]*session)
		c.pendingSessions = make(map[sessionKey]*session)
	}
	return c
}

// dialWithWire performs the client fake 3-way handshake over wire and starts the
// background receive loop upon success. On failure, wire is closed.
func dialWithWire(wire packetWire, localIP netip.Addr, remote netip.AddrPort, opts Options) (*fakeTCPConn, error) {
	opts = opts.withDefaults()
	remote = netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
	localIP = localIP.Unmap()

	isn := randUint32()
	tsOff := randUint32()
	now := time.Now()
	sess := &session{
		state:     stateSynSent,
		wire:      wire,
		localIP:   localIP,
		remote:    remote,
		localSeq:  isn,
		tsOffset:  tsOff,
		createdAt: now,
		lastSeen:  now,
	}

	c := newBaseConn(false, []packetWire{wire}, wire.LocalAddr(), !wire.IsIPv6(), wire.IsIPv6(), opts)
	c.clientSession = sess

	if err := c.clientHandshake(wire, sess, opts.HandshakeTimeout); err != nil {
		_ = wire.Close()
		return nil, err
	}

	// Clear handshake deadlines before spawning background reader.
	_ = wire.SetReadDeadline(time.Time{})
	_ = wire.SetWriteDeadline(time.Time{})

	c.wg.Add(1)
	go c.readLoop(wire)
	return c, nil
}

// listenWithWiresE runs BeforeStart (if configured), drains any packets queued
// prior to start, and launches server readLoop/gcLoop goroutines. If BeforeStart
// or Drain returns an error or panics, all wires are closed.
func listenWithWiresE(wires []packetWire, localAddr net.Addr, boundV4, boundV6 bool, opts Options) (*fakeTCPConn, error) {
	started := false
	defer func() {
		if !started {
			for _, w := range wires {
				_ = w.Close()
			}
		}
	}()
	if opts.BeforeStart != nil {
		if err := opts.BeforeStart(BoundInfo{
			LocalAddr: localAddr,
			IPv4:      boundV4,
			IPv6:      boundV6,
		}); err != nil {
			return nil, err
		}
	}
	for _, w := range wires {
		if dw, ok := w.(drainableWire); ok {
			if err := dw.Drain(); err != nil {
				return nil, err
			}
		}
	}
	c := newBaseConn(true, wires, localAddr, boundV4, boundV6, opts)
	for _, w := range wires {
		c.wg.Add(1)
		go c.readLoop(w)
	}
	c.wg.Add(1)
	go c.gcLoop()
	started = true
	return c, nil
}

func listenPacketConnWithWires(wires []packetWire, localAddr net.Addr, boundV4, boundV6 bool, opts Options) (net.PacketConn, error) {
	conn, err := listenWithWiresE(wires, localAddr, boundV4, boundV6, opts)
	if err != nil {
		return nil, err
	}
	return conn, nil
}

func dialPacketConnWithWire(wire packetWire, localIP netip.Addr, remote netip.AddrPort, opts Options) (net.PacketConn, error) {
	conn, err := dialWithWire(wire, localIP, remote, opts)
	if err != nil {
		return nil, err
	}
	return conn, nil
}

func (c *fakeTCPConn) clientHandshake(w packetWire, s *session, timeout time.Duration) error {
	overallDeadline := time.Now().Add(timeout)
	backoff := 500 * time.Millisecond
	const maxBackoff = 2 * time.Second

	readBuf := make([]byte, packetBufSize)
	txBuf := make([]byte, packetBufSize)
	isn := s.localSeq
	localPort := w.LocalPort()
	remotePort := s.remote.Port()
	remoteIP := s.remote.Addr()

	for {
		synSeg := tcpSegment{
			SrcPort: localPort,
			DstPort: remotePort,
			Seq:     isn,
			Flags:   flagSYN,
			Window:  defaultWindow,
			TSval:   tsNow(s.tsOffset),
		}
		raw, err := encodeSegment(txBuf, synSeg, s.localIP, remoteIP, w.IsIPv6(), w.ChecksumOffload())
		if err != nil {
			return err
		}
		if err := w.SetWriteDeadline(overallDeadline); err != nil {
			return err
		}
		if err := w.WritePacket(s.localIP, remoteIP, raw); err != nil {
			return fmt.Errorf("faketcp: send SYN failed: %w", err)
		}

		retryAt := time.Now().Add(backoff)
		if retryAt.After(overallDeadline) {
			retryAt = overallDeadline
		}

		for {
			if err := w.SetReadDeadline(retryAt); err != nil {
				return err
			}
			pkt, err := w.ReadPacket(readBuf)
			if err != nil {
				if isTimeoutError(err) {
					if !time.Now().Before(overallDeadline) {
						return fmt.Errorf("faketcp: handshake timeout: %w", os.ErrDeadlineExceeded)
					}
					break // retry SYN
				}
				return fmt.Errorf("faketcp: handshake read failed: %w", err)
			}

			if pkt.RemoteIP.Unmap() != remoteIP {
				continue
			}
			seg, err := decodeSegment(pkt.Payload, pkt.RemoteIP, pkt.LocalIP, w.ChecksumOffload())
			if err != nil {
				continue
			}
			if seg.SrcPort != remotePort || seg.DstPort != localPort {
				continue
			}
			if seg.Flags&(flagSYN|flagACK) != (flagSYN | flagACK) {
				continue
			}
			if seg.Ack != isn+1 {
				continue
			}

			// Handshake matched: advance state and send final ACK.
			s.localSeq = isn + 1
			s.ackNum = seg.Seq + 1
			if seg.HasTS {
				s.peerTSval = seg.TSval
			}
			s.state = stateEstablished
			s.lastSeen = time.Now()

			ackSeg := tcpSegment{
				SrcPort: localPort,
				DstPort: remotePort,
				Seq:     s.localSeq,
				Ack:     s.ackNum,
				Flags:   flagACK,
				Window:  defaultWindow,
				TSval:   tsNow(s.tsOffset),
				TSecr:   s.peerTSval,
			}
			ackRaw, err := encodeSegment(txBuf, ackSeg, s.localIP, remoteIP, w.IsIPv6(), w.ChecksumOffload())
			if err != nil {
				return err
			}
			if err := w.SetWriteDeadline(overallDeadline); err != nil {
				return err
			}
			if err := w.WritePacket(s.localIP, remoteIP, ackRaw); err != nil {
				return fmt.Errorf("faketcp: send ACK failed: %w", err)
			}
			return nil
		}

		backoff *= 2
		if backoff > maxBackoff {
			backoff = maxBackoff
		}
	}
}

func (c *fakeTCPConn) readLoop(w packetWire) {
	defer c.wg.Done()
	readBuf := make([]byte, packetBufSize)
	localPort := w.LocalPort()
	offload := w.ChecksumOffload()

	for {
		pkt, err := w.ReadPacket(readBuf)
		if err != nil {
			if c.isClosed() {
				return
			}
			if isTimeoutError(err) {
				continue
			}
			c.recordFatalError(err)
			return
		}

		remoteIP := pkt.RemoteIP.Unmap()
		if !remoteIP.IsValid() {
			continue
		}
		seg, err := decodeSegment(pkt.Payload, remoteIP, pkt.LocalIP.Unmap(), offload)
		if err != nil {
			continue
		}
		if seg.DstPort != localPort {
			continue
		}

		if c.isServer {
			c.handleServerSegment(w, pkt.LocalIP.Unmap(), remoteIP, seg)
		} else {
			c.handleClientSegment(w, remoteIP, seg)
		}
	}
}

func (c *fakeTCPConn) handleClientSegment(w packetWire, remoteIP netip.Addr, seg tcpSegment) {
	s := c.clientSession
	if remoteIP != s.remote.Addr() || seg.SrcPort != s.remote.Port() {
		return
	}

	// Ignore unsolicited/spoofed RST to resist middlebox RST injection.
	if seg.Flags&flagRST != 0 {
		return
	}

	// Duplicate SYN+ACK means server missed our final ACK: resend pure ACK.
	if seg.Flags&(flagSYN|flagACK) == (flagSYN | flagACK) {
		s.mu.Lock()
		if seg.HasTS {
			s.peerTSval = seg.TSval
		}
		seq := s.localSeq
		ack := s.ackNum
		tsecr := s.peerTSval
		localIP := s.localIP
		tsOff := s.tsOffset
		s.lastSeen = time.Now()
		s.mu.Unlock()

		c.sendControl(w, localIP, remoteIP, tcpSegment{
			SrcPort: w.LocalPort(),
			DstPort: s.remote.Port(),
			Seq:     seq,
			Ack:     ack,
			Flags:   flagACK,
			Window:  defaultWindow,
			TSval:   tsNow(tsOff),
			TSecr:   tsecr,
		})
		return
	}

	if seg.Flags&flagACK == 0 || len(seg.Payload) == 0 {
		return
	}

	endSeq := seg.Seq + uint32(len(seg.Payload))
	s.mu.Lock()
	if !seqPlausible(seg.Seq, endSeq, s.ackNum) {
		s.mu.Unlock()
		return
	}
	if seqAfter(endSeq, s.ackNum) && seqWithinWindow(endSeq, s.ackNum) {
		s.ackNum = endSeq
	}
	if seg.HasTS {
		s.peerTSval = seg.TSval
	}
	s.lastSeen = time.Now()
	s.mu.Unlock()

	c.enqueuePayload(seg.Payload, addrPortToUDPAddr(s.remote))
}

func (c *fakeTCPConn) handleServerSegment(w packetWire, localIP, remoteIP netip.Addr, seg tcpSegment) {
	key := sessionKey{
		localIP: localIP.Unmap(),
		remote:  netip.AddrPortFrom(remoteIP, seg.SrcPort),
	}

	// Ignore unauthenticated RST packets to resist off-path RST spoofing.
	if seg.Flags&flagRST != 0 {
		return
	}

	// Handle SYN (without ACK).
	if seg.Flags&flagSYN != 0 && seg.Flags&flagACK == 0 {
		c.handleServerSYN(w, localIP, key, seg)
		return
	}

	c.sessionsMu.RLock()
	s := c.sessions[key]
	pending := c.pendingSessions[key]
	c.sessionsMu.RUnlock()

	// Promote pending reconnection handshake only after valid 3-way ACK arrives,
	// so blind spoofed SYNs cannot tear down an active established session.
	if pending != nil && seg.Flags&flagACK != 0 && seg.Flags&flagFIN == 0 {
		pending.mu.Lock()
		match := pending.state == stateSynReceived && seg.Ack == pending.localSeq
		pending.mu.Unlock()
		if match {
			c.sessionsMu.Lock()
			if c.pendingSessions[key] == pending {
				delete(c.pendingSessions, key)
				if old := c.sessions[key]; old != nil {
					old.mu.Lock()
					wasHalfOpen := old.state == stateSynReceived
					old.state = stateClosed
					old.mu.Unlock()
					if wasHalfOpen {
						c.halfOpenCount.Add(-1)
					}
				}
				pending.mu.Lock()
				if pending.state == stateSynReceived {
					pending.state = stateEstablished
					c.halfOpenCount.Add(-1)
				}
				pending.mu.Unlock()
				c.sessions[key] = pending
				s = pending
			} else {
				s = c.sessions[key]
			}
			c.sessionsMu.Unlock()
		}
	}

	if s == nil {
		return
	}

	// Handle FIN: require ACK within recent send window to resist off-path spoofed FIN.
	if seg.Flags&flagFIN != 0 {
		if seg.Flags&flagACK == 0 {
			return
		}
		s.mu.Lock()
		valid := s.state != stateClosed && seqInRecentWindow(seg.Ack, s.localSeq)
		s.mu.Unlock()
		if valid {
			c.sessionsMu.Lock()
			if c.sessions[key] == s {
				delete(c.sessions, key)
				s.mu.Lock()
				if s.state == stateSynReceived {
					c.halfOpenCount.Add(-1)
				}
				s.state = stateClosed
				s.mu.Unlock()
				if p := c.pendingSessions[key]; p != nil {
					delete(c.pendingSessions, key)
					p.mu.Lock()
					if p.state == stateSynReceived {
						c.halfOpenCount.Add(-1)
					}
					p.state = stateClosed
					p.mu.Unlock()
				}
			}
			c.sessionsMu.Unlock()
		}
		return
	}

	if seg.Flags&flagACK == 0 {
		return
	}

	now := time.Now()
	var deliver bool
	s.mu.Lock()
	if s.state == stateClosed {
		s.mu.Unlock()
		return
	}
	if s.state == stateSynReceived {
		if seg.Ack != s.localSeq {
			s.mu.Unlock()
			return
		}
		s.state = stateEstablished
		c.halfOpenCount.Add(-1)
	}
	endSeq := seg.Seq + uint32(len(seg.Payload))
	if !seqPlausible(seg.Seq, endSeq, s.ackNum) {
		s.mu.Unlock()
		return
	}
	s.lastSeen = now
	if seg.HasTS {
		s.peerTSval = seg.TSval
	}
	if len(seg.Payload) > 0 {
		if seqAfter(endSeq, s.ackNum) && seqWithinWindow(endSeq, s.ackNum) {
			s.ackNum = endSeq
		}
		deliver = true
	}
	s.mu.Unlock()

	if deliver {
		c.enqueuePayload(seg.Payload, &sessionAddr{localIP: key.localIP, remote: key.remote})
	}
}

func (c *fakeTCPConn) handleServerSYN(w packetWire, localIP netip.Addr, key sessionKey, seg tcpSegment) {
	now := time.Now()
	var replySeq, replyAck, tsOff, tsecr uint32
	var replyLocalIP netip.Addr
	var replyWire packetWire

	c.sessionsMu.Lock()
	existing := c.sessions[key]
	if existing != nil {
		existing.mu.Lock()
		if existing.peerISN == seg.Seq {
			if existing.state == stateEstablished {
				// Delayed duplicate SYN on an already established session: ignore.
				existing.mu.Unlock()
				c.sessionsMu.Unlock()
				return
			}
			// Idempotent SYN retransmission while in synReceived: reuse serverISN.
			if seg.HasTS {
				existing.peerTSval = seg.TSval
			}
			existing.lastSeen = now
			replySeq = existing.serverISN
			replyAck = existing.ackNum
			tsOff = existing.tsOffset
			tsecr = existing.peerTSval
			replyLocalIP = existing.localIP
			replyWire = existing.wire
			existing.mu.Unlock()
			c.sessionsMu.Unlock()

			c.sendControl(replyWire, replyLocalIP, key.remote.Addr(), tcpSegment{
				SrcPort: replyWire.LocalPort(),
				DstPort: key.remote.Port(),
				Seq:     replySeq,
				Ack:     replyAck,
				Flags:   flagSYN | flagACK,
				Window:  defaultWindow,
				TSval:   tsNow(tsOff),
				TSecr:   tsecr,
			})
			return
		}
		if existing.state == stateEstablished {
			existing.mu.Unlock()
			// Stage reconnection as pending without interrupting the established session.
			pending := c.pendingSessions[key]
			if pending != nil {
				pending.mu.Lock()
				if pending.peerISN == seg.Seq {
					if seg.HasTS {
						pending.peerTSval = seg.TSval
					}
					pending.lastSeen = now
					replySeq = pending.serverISN
					replyAck = pending.ackNum
					tsOff = pending.tsOffset
					tsecr = pending.peerTSval
					replyLocalIP = pending.localIP
					replyWire = pending.wire
					pending.mu.Unlock()
					c.sessionsMu.Unlock()

					c.sendControl(replyWire, replyLocalIP, key.remote.Addr(), tcpSegment{
						SrcPort: replyWire.LocalPort(),
						DstPort: key.remote.Port(),
						Seq:     replySeq,
						Ack:     replyAck,
						Flags:   flagSYN | flagACK,
						Window:  defaultWindow,
						TSval:   tsNow(tsOff),
						TSecr:   tsecr,
					})
					return
				}
				pending.state = stateClosed
				pending.mu.Unlock()
			} else if c.halfOpenCount.Load() >= int64(c.maxHalfOpen) {
				c.sessionsMu.Unlock()
				return
			}

			serverISN := randUint32()
			tsOff = randUint32()
			if seg.HasTS {
				tsecr = seg.TSval
			}
			newPending := &session{
				state:     stateSynReceived,
				wire:      w,
				localIP:   localIP.Unmap(),
				remote:    key.remote,
				peerISN:   seg.Seq,
				serverISN: serverISN,
				localSeq:  serverISN + 1,
				ackNum:    seg.Seq + 1,
				tsOffset:  tsOff,
				peerTSval: tsecr,
				createdAt: now,
				lastSeen:  now,
			}
			c.pendingSessions[key] = newPending
			if pending == nil {
				c.halfOpenCount.Add(1)
			}
			c.sessionsMu.Unlock()

			c.sendControl(w, localIP, key.remote.Addr(), tcpSegment{
				SrcPort: w.LocalPort(),
				DstPort: key.remote.Port(),
				Seq:     serverISN,
				Ack:     seg.Seq + 1,
				Flags:   flagSYN | flagACK,
				Window:  defaultWindow,
				TSval:   tsNow(tsOff),
				TSecr:   tsecr,
			})
			return
		}
		// Replacing an existing half-open session (new client ISN before handshake completed).
		existing.state = stateClosed
		existing.mu.Unlock()
		c.halfOpenCount.Add(-1)
	} else if c.halfOpenCount.Load() >= int64(c.maxHalfOpen) || len(c.sessions) >= c.maxSessions {
		// O(1) half-open flood and total-session capacity checks.
		c.sessionsMu.Unlock()
		return
	}

	serverISN := randUint32()
	tsOff = randUint32()
	if seg.HasTS {
		tsecr = seg.TSval
	}
	s := &session{
		state:     stateSynReceived,
		wire:      w,
		localIP:   localIP.Unmap(),
		remote:    key.remote,
		peerISN:   seg.Seq,
		serverISN: serverISN,
		localSeq:  serverISN + 1,
		ackNum:    seg.Seq + 1,
		tsOffset:  tsOff,
		peerTSval: tsecr,
		createdAt: now,
		lastSeen:  now,
	}
	c.sessions[key] = s
	c.halfOpenCount.Add(1)
	c.sessionsMu.Unlock()

	c.sendControl(w, localIP, key.remote.Addr(), tcpSegment{
		SrcPort: w.LocalPort(),
		DstPort: key.remote.Port(),
		Seq:     serverISN,
		Ack:     seg.Seq + 1,
		Flags:   flagSYN | flagACK,
		Window:  defaultWindow,
		TSval:   tsNow(tsOff),
		TSecr:   tsecr,
	})
}

func (c *fakeTCPConn) sendControl(w packetWire, localIP, remoteIP netip.Addr, seg tcpSegment) {
	buf := c.bufPool.Get().([]byte)
	defer c.bufPool.Put(buf)
	raw, err := encodeSegment(buf, seg, localIP, remoteIP, w.IsIPv6(), w.ChecksumOffload())
	if err != nil {
		return
	}
	_ = w.WritePacket(localIP, remoteIP, raw)
}

func (c *fakeTCPConn) enqueuePayload(payload []byte, addr net.Addr) {
	if len(payload) > packetBufSize {
		// Allocate oversized buffer only for exceptional payloads > 4096B.
		buf := make([]byte, len(payload))
		copy(buf, payload)
		pkt := queuedPacket{buf: buf, n: len(payload), addr: addr}
		select {
		case c.recvQueue <- pkt:
		default:
		}
		return
	}

	buf := c.bufPool.Get().([]byte)
	n := copy(buf, payload)
	pkt := queuedPacket{buf: buf, n: n, addr: addr}
	select {
	case c.recvQueue <- pkt:
	default:
		// Bounded queue full: drop packet non-blockingly and recycle buffer to prevent Close deadlock.
		c.bufPool.Put(buf)
	}
}

func (c *fakeTCPConn) gcLoop() {
	defer c.wg.Done()
	ticker := time.NewTicker(c.gcInterval)
	defer ticker.Stop()

	for {
		select {
		case <-c.closeChan:
			return
		case now := <-ticker.C:
			c.cleanupExpiredSessions(now)
		}
	}
}

func (c *fakeTCPConn) cleanupExpiredSessions(now time.Time) {
	c.sessionsMu.Lock()
	defer c.sessionsMu.Unlock()
	for k, s := range c.sessions {
		s.mu.Lock()
		expired := (s.state == stateSynReceived && now.Sub(s.lastSeen) > c.halfOpenTimeout) ||
			(s.state == stateEstablished && now.Sub(s.lastSeen) > c.idleTimeout)
		if expired {
			if s.state == stateSynReceived {
				c.halfOpenCount.Add(-1)
			}
			s.state = stateClosed
			delete(c.sessions, k)
		}
		s.mu.Unlock()
	}
	for k, p := range c.pendingSessions {
		p.mu.Lock()
		expired := p.state == stateSynReceived && now.Sub(p.lastSeen) > c.halfOpenTimeout
		if expired {
			c.halfOpenCount.Add(-1)
			p.state = stateClosed
			delete(c.pendingSessions, k)
		}
		p.mu.Unlock()
	}
}

func (c *fakeTCPConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		// Fast path: check closed before reading.
		if c.isClosed() {
			return 0, nil, net.ErrClosed
		}

		// Try immediate non-blocking receive first unless deadline already expired.
		c.deadlineMu.Lock()
		dl := c.readDeadline
		dlCh := c.deadlineCh
		c.deadlineMu.Unlock()

		if !dl.IsZero() && !time.Now().Before(dl) {
			return 0, nil, os.ErrDeadlineExceeded
		}

		select {
		case pkt := <-c.recvQueue:
			n := copy(p, pkt.buf[:pkt.n])
			if cap(pkt.buf) == packetBufSize {
				c.bufPool.Put(pkt.buf[:packetBufSize])
			}
			return n, pkt.addr, nil
		default:
		}

		if err := c.getFatalErr(); err != nil {
			return 0, nil, err
		}

		var timer *time.Timer
		var timerC <-chan time.Time
		if !dl.IsZero() {
			timer = time.NewTimer(time.Until(dl))
			timerC = timer.C
		}

		select {
		case pkt := <-c.recvQueue:
			if timer != nil {
				timer.Stop()
			}
			n := copy(p, pkt.buf[:pkt.n])
			if cap(pkt.buf) == packetBufSize {
				c.bufPool.Put(pkt.buf[:packetBufSize])
			}
			return n, pkt.addr, nil
		case <-c.closeChan:
			if timer != nil {
				timer.Stop()
			}
			return 0, nil, net.ErrClosed
		case <-c.fatalCh:
			if timer != nil {
				timer.Stop()
			}
			return 0, nil, c.getFatalErr()
		case <-timerC:
			return 0, nil, os.ErrDeadlineExceeded
		case <-dlCh:
			if timer != nil {
				timer.Stop()
			}
			// Deadline changed; loop to re-evaluate.
		}
	}
}

func (c *fakeTCPConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if c.isClosed() {
		return 0, net.ErrClosed
	}
	if err := c.getFatalErr(); err != nil {
		return 0, err
	}

	var s *session
	if !c.isServer {
		s = c.clientSession
	} else {
		if sa, ok := addr.(*sessionAddr); ok {
			key := sessionKey{localIP: sa.localIP.Unmap(), remote: sa.remote}
			c.sessionsMu.RLock()
			s = c.sessions[key]
			c.sessionsMu.RUnlock()
		} else {
			ap, err := addrToAddrPort(addr)
			if err != nil {
				return 0, err
			}
			c.sessionsMu.RLock()
			s = c.sessions[sessionKey{remote: ap}]
			if s == nil {
				for k, cand := range c.sessions {
					if k.remote == ap {
						s = cand
						break
					}
				}
			}
			c.sessionsMu.RUnlock()
		}
		if s == nil {
			// Session expired or unknown: silently drop and let QUIC handle recovery.
			return len(p), nil
		}
	}

	s.mu.Lock()
	if s.state != stateEstablished {
		s.mu.Unlock()
		if c.isServer {
			return len(p), nil
		}
		return 0, net.ErrClosed
	}
	sendSeq := s.localSeq
	s.localSeq += uint32(len(p))
	ack := s.ackNum
	tsecr := s.peerTSval
	localIP := s.localIP
	remote := s.remote
	w := s.wire
	tsOff := s.tsOffset
	s.lastSeen = time.Now()
	s.mu.Unlock()

	seg := tcpSegment{
		SrcPort: w.LocalPort(),
		DstPort: remote.Port(),
		Seq:     sendSeq,
		Ack:     ack,
		Flags:   flagPSH | flagACK,
		Window:  defaultWindow,
		TSval:   tsNow(tsOff),
		TSecr:   tsecr,
		Payload: p,
	}

	needLen := dataHeaderLen + len(p)
	var buf []byte
	var pooled bool
	if needLen <= packetBufSize {
		buf = c.bufPool.Get().([]byte)
		pooled = true
	} else {
		buf = make([]byte, needLen)
	}
	raw, err := encodeSegment(buf, seg, localIP, remote.Addr(), w.IsIPv6(), w.ChecksumOffload())
	if err != nil {
		if pooled {
			c.bufPool.Put(buf)
		}
		return 0, err
	}
	err = w.WritePacket(localIP, remote.Addr(), raw)
	if pooled {
		c.bufPool.Put(buf)
	}
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *fakeTCPConn) Close() error {
	var firstErr error
	c.closeOnce.Do(func() {
		// On client close, send a best-effort FIN|ACK so intermediate NATs release state cleanly.
		if !c.isServer && c.clientSession != nil {
			s := c.clientSession
			s.mu.Lock()
			if s.state == stateEstablished {
				seq := s.localSeq
				s.localSeq++
				ack := s.ackNum
				tsecr := s.peerTSval
				localIP := s.localIP
				remote := s.remote
				w := s.wire
				tsOff := s.tsOffset
				s.mu.Unlock()

				_ = w.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
				c.sendControl(w, localIP, remote.Addr(), tcpSegment{
					SrcPort: w.LocalPort(),
					DstPort: remote.Port(),
					Seq:     seq,
					Ack:     ack,
					Flags:   flagFIN | flagACK,
					Window:  defaultWindow,
					TSval:   tsNow(tsOff),
					TSecr:   tsecr,
				})
			} else {
				s.mu.Unlock()
			}
		}

		close(c.closeChan)
		for _, w := range c.wires {
			if err := w.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		c.wg.Wait()

		// Drain remaining queued buffers back to pool.
		for {
			select {
			case pkt := <-c.recvQueue:
				if cap(pkt.buf) == packetBufSize {
					c.bufPool.Put(pkt.buf[:packetBufSize])
				}
			default:
				return
			}
		}
	})
	return firstErr
}

func (c *fakeTCPConn) LocalAddr() net.Addr {
	return c.local
}

func (c *fakeTCPConn) SetDeadline(t time.Time) error {
	errR := c.SetReadDeadline(t)
	errW := c.SetWriteDeadline(t)
	return errors.Join(errR, errW)
}

func (c *fakeTCPConn) SetReadDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	c.readDeadline = t
	close(c.deadlineCh)
	c.deadlineCh = make(chan struct{})
	c.deadlineMu.Unlock()
	return nil
}

func (c *fakeTCPConn) SetWriteDeadline(t time.Time) error {
	var firstErr error
	for _, w := range c.wires {
		if err := w.SetWriteDeadline(t); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (c *fakeTCPConn) SetReadBuffer(bytes int) error {
	var firstErr error
	for _, w := range c.wires {
		if err := w.SetReadBuffer(bytes); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (c *fakeTCPConn) SetWriteBuffer(bytes int) error {
	var firstErr error
	for _, w := range c.wires {
		if err := w.SetWriteBuffer(bytes); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (c *fakeTCPConn) BoundFamilies() (ipv4, ipv6 bool) {
	return c.boundV4, c.boundV6
}

func (c *fakeTCPConn) isClosed() bool {
	select {
	case <-c.closeChan:
		return true
	default:
		return false
	}
}

func (c *fakeTCPConn) recordFatalError(err error) {
	if err == nil {
		return
	}
	c.fatalOnce.Do(func() {
		c.fatalMu.Lock()
		c.fatalErr = err
		c.fatalMu.Unlock()
		close(c.fatalCh)
		for _, w := range c.wires {
			_ = w.Close()
		}
	})
}

func (c *fakeTCPConn) getFatalErr() error {
	c.fatalMu.Lock()
	defer c.fatalMu.Unlock()
	return c.fatalErr
}

func isTimeoutError(err error) bool {
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}
