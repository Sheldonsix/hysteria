package faketcp

import (
	"crypto/rand"
	"encoding/binary"
	"net/netip"
	"sync"
	"time"
)

type sessionState uint8

const (
	stateSynSent sessionState = iota
	stateSynReceived
	stateEstablished
	stateClosed
)

const (
	finAckWindow      uint32 = 1 << 20  // 1 MiB recent send window for validating FIN|ACK
	maxSeqForwardJump uint32 = 32 << 20 // 32 MiB max sequence window around ackNum
)

var processStart = time.Now()

type sessionKey struct {
	localIP netip.Addr
	remote  netip.AddrPort
}

// sessionAddr carries both the remote endpoint and the server local IP that
// received the packet, so wildcard multi-IP servers reply from the matching IP.
type sessionAddr struct {
	localIP netip.Addr
	remote  netip.AddrPort
}

func (a *sessionAddr) Network() string { return "udp" }
func (a *sessionAddr) String() string  { return a.remote.String() }

type session struct {
	mu sync.Mutex

	state     sessionState
	wire      packetWire
	localIP   netip.Addr
	remote    netip.AddrPort
	peerISN   uint32
	serverISN uint32
	localSeq  uint32
	ackNum    uint32
	tsOffset  uint32
	peerTSval uint32
	createdAt time.Time
	lastSeen  time.Time
}

func randUint32() uint32 {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return binary.BigEndian.Uint32(b[:])
}

func tsNow(offset uint32) uint32 {
	return offset + uint32(time.Since(processStart).Milliseconds())
}

// seqAfter reports whether sequence number a is strictly ahead of b in modulo-2^32 arithmetic.
func seqAfter(a, b uint32) bool {
	return int32(a-b) > 0
}

// seqWithinWindow reports whether endSeq is ahead of (or equal to) ackNum within maxSeqForwardJump.
func seqWithinWindow(endSeq, ackNum uint32) bool {
	return uint32(endSeq-ackNum) <= maxSeqForwardJump
}

// seqPlausible reports whether a segment covering [segSeq, endSeq) lies within
// maxSeqForwardJump ahead of or behind ackNum in modulo-2^32 sequence space.
func seqPlausible(segSeq, endSeq, ackNum uint32) bool {
	return uint32(endSeq-ackNum) <= maxSeqForwardJump || uint32(ackNum-segSeq) <= maxSeqForwardJump
}

// seqInRecentWindow reports whether ack equals localSeq or lags behind it within finAckWindow.
func seqInRecentWindow(ack, localSeq uint32) bool {
	return uint32(localSeq-ack) <= finAckWindow
}
