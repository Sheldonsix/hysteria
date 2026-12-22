//go:build linux

package faketcp

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// evalClassicBPF executes a minimal classic BPF VM for the instructions emitted by buildIPv4BPF / buildIPv6BPF.
func evalClassicBPF(t *testing.T, prog []unix.SockFilter, pkt []byte) uint32 {
	t.Helper()
	var A, X uint32
	for pc := 0; pc < len(prog); {
		ins := prog[pc]
		switch ins.Code {
		case unix.BPF_LD | unix.BPF_H | unix.BPF_ABS:
			off := int(ins.K)
			if off+2 > len(pkt) {
				return 0
			}
			A = uint32(binary.BigEndian.Uint16(pkt[off : off+2]))
			pc++
		case unix.BPF_LDX | unix.BPF_B | unix.BPF_MSH:
			off := int(ins.K)
			if off >= len(pkt) {
				return 0
			}
			X = uint32(pkt[off]&0x0f) * 4
			pc++
		case unix.BPF_LD | unix.BPF_H | unix.BPF_IND:
			off := int(X + ins.K)
			if off+2 > len(pkt) {
				return 0
			}
			A = uint32(binary.BigEndian.Uint16(pkt[off : off+2]))
			pc++
		case unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K:
			if A&ins.K != 0 {
				pc += 1 + int(ins.Jt)
			} else {
				pc += 1 + int(ins.Jf)
			}
		case unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K:
			if A == ins.K {
				pc += 1 + int(ins.Jt)
			} else {
				pc += 1 + int(ins.Jf)
			}
		case unix.BPF_RET | unix.BPF_K:
			return ins.K
		default:
			t.Fatalf("unexpected BPF opcode 0x%x at pc=%d", ins.Code, pc)
		}
	}
	t.Fatalf("BPF program fell off end without RET")
	return 0
}

func makeTestIPv4TCPFrame(ihlBytes int, fragField uint16, srcPort, dstPort uint16, payload []byte) []byte {
	totalLen := ihlBytes + 20 + len(payload)
	pkt := make([]byte, totalLen)
	pkt[0] = (4 << 4) | byte(ihlBytes/4)
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	binary.BigEndian.PutUint16(pkt[6:8], fragField)
	pkt[9] = 6 // TCP
	copy(pkt[12:16], []byte{192, 0, 2, 10})
	copy(pkt[16:20], []byte{198, 51, 100, 20})
	binary.BigEndian.PutUint16(pkt[ihlBytes:ihlBytes+2], srcPort)
	binary.BigEndian.PutUint16(pkt[ihlBytes+2:ihlBytes+4], dstPort)
	pkt[ihlBytes+12] = 5 << 4
	copy(pkt[ihlBytes+20:], payload)
	return pkt
}

func TestIPv4ClassicBPFFilter(t *testing.T) {
	srvProg := buildIPv4BPF(443, 0)
	cliProg := buildIPv4BPF(54321, 443)

	// Matching server packet (standard 20B IPv4 header + DF flag 0x4000 set, frag offset 0).
	pktMatchSrv := makeTestIPv4TCPFrame(20, 0x4000, 54321, 443, []byte("ok"))
	assert.Equal(t, uint32(0xffffffff), evalClassicBPF(t, srvProg, pktMatchSrv))

	// Matching server packet with IPv4 options (24B IPv4 header).
	pktWithIPOpts := makeTestIPv4TCPFrame(24, 0x4000, 12345, 443, []byte("ok"))
	assert.Equal(t, uint32(0xffffffff), evalClassicBPF(t, srvProg, pktWithIPOpts))

	// Wrong dstPort rejected.
	pktWrongDst := makeTestIPv4TCPFrame(20, 0x4000, 54321, 80, []byte("no"))
	assert.Equal(t, uint32(0), evalClassicBPF(t, srvProg, pktWrongDst))

	// Non-initial IPv4 fragment (frag offset = 1) must be dropped even if bytes at [X+2] happen to be 443.
	pktFrag := makeTestIPv4TCPFrame(20, 0x0001, 54321, 443, []byte("frag"))
	assert.Equal(t, uint32(0), evalClassicBPF(t, srvProg, pktFrag))
	assert.Equal(t, uint32(0), evalClassicBPF(t, cliProg, pktFrag))

	// Client filter requires both dstPort == 54321 and srcPort == 443.
	pktMatchCli := makeTestIPv4TCPFrame(20, 0x4000, 443, 54321, []byte("ok"))
	assert.Equal(t, uint32(0xffffffff), evalClassicBPF(t, cliProg, pktMatchCli))

	pktWrongSrcCli := makeTestIPv4TCPFrame(20, 0x4000, 8443, 54321, []byte("no"))
	assert.Equal(t, uint32(0), evalClassicBPF(t, cliProg, pktWrongSrcCli))
}

func TestIPv6ClassicBPFFilter(t *testing.T) {
	srvProg := buildIPv6BPF(443, 0)
	cliProg := buildIPv6BPF(54321, 443)

	makeTCP := func(src, dst uint16) []byte {
		b := make([]byte, 20)
		binary.BigEndian.PutUint16(b[0:2], src)
		binary.BigEndian.PutUint16(b[2:4], dst)
		return b
	}

	assert.Equal(t, uint32(0xffffffff), evalClassicBPF(t, srvProg, makeTCP(12345, 443)))
	assert.Equal(t, uint32(0), evalClassicBPF(t, srvProg, makeTCP(12345, 80)))

	assert.Equal(t, uint32(0xffffffff), evalClassicBPF(t, cliProg, makeTCP(443, 54321)))
	assert.Equal(t, uint32(0), evalClassicBPF(t, cliProg, makeTCP(8443, 54321)))
	assert.Equal(t, uint32(0), evalClassicBPF(t, cliProg, makeTCP(443, 54322)))
}

func TestParseIPv4Packet(t *testing.T) {
	frame := makeTestIPv4TCPFrame(20, 0x4000, 12345, 443, []byte("hello"))
	// Append 10 bytes of link-layer trailing padding; parseIPv4Packet must slice strictly to TotalLength.
	padded := append(append([]byte(nil), frame...), make([]byte, 10)...)

	src, dst, tcp, ok := parseIPv4Packet(padded, len(padded))
	require.True(t, ok)
	assert.Equal(t, netip.MustParseAddr("192.0.2.10"), src)
	assert.Equal(t, netip.MustParseAddr("198.51.100.20"), dst)
	assert.Equal(t, 20+5, len(tcp))
	assert.Equal(t, []byte("hello"), tcp[20:])

	// Truncated totalLen (> n) rejected.
	badTot := append([]byte(nil), frame...)
	binary.BigEndian.PutUint16(badTot[2:4], uint16(len(badTot)+4))
	_, _, _, ok = parseIPv4Packet(badTot, len(badTot))
	assert.False(t, ok)

	// Invalid IHL (< 20) rejected.
	badIHL := append([]byte(nil), frame...)
	badIHL[0] = (4 << 4) | 4
	_, _, _, ok = parseIPv4Packet(badIHL, len(badIHL))
	assert.False(t, ok)

	// Non-IPv4 version rejected.
	badVer := append([]byte(nil), frame...)
	badVer[0] = (6 << 4) | 5
	_, _, _, ok = parseIPv4Packet(badVer, len(badVer))
	assert.False(t, ok)
}

func TestParseIPv6PktInfoDst(t *testing.T) {
	want := netip.MustParseAddr("2001:db8::42")
	oob := unix.PktInfo6(&unix.Inet6Pktinfo{Addr: want.As16(), Ifindex: 2})

	got := parseIPv6PktInfoDst(oob)
	assert.Equal(t, want, got)

	// Invalid or empty oob yields invalid Addr without panicking.
	assert.False(t, parseIPv6PktInfoDst(nil).IsValid())
	assert.False(t, parseIPv6PktInfoDst([]byte{1, 2, 3}).IsValid())
}

type fakeRawConn struct {
	writeErr   error
	controlErr error
	calls      int
}

func (f *fakeRawConn) Control(fn func(fd uintptr)) error {
	if f.controlErr != nil {
		return f.controlErr
	}
	fn(42)
	return nil
}
func (f *fakeRawConn) Read(func(fd uintptr) bool) error { return nil }
func (f *fakeRawConn) Write(fn func(fd uintptr) bool) error {
	for {
		f.calls++
		if f.writeErr != nil {
			return f.writeErr
		}
		if fn(42) {
			return nil
		}
	}
}

func TestWriteRawWithRetry(t *testing.T) {
	t.Run("swallows transient ENOBUFS as packet drop", func(t *testing.T) {
		rc := &fakeRawConn{}
		var attempts int
		err := writeRawWithRetry(rc, func(fd int) error {
			attempts++
			return unix.ENOBUFS
		})
		require.NoError(t, err)
		assert.Equal(t, 1, attempts)
	})

	t.Run("retries EINTR until success", func(t *testing.T) {
		rc := &fakeRawConn{}
		var attempts int
		err := writeRawWithRetry(rc, func(fd int) error {
			attempts++
			if attempts < 3 {
				return unix.EINTR
			}
			return nil
		})
		require.NoError(t, err)
		assert.Equal(t, 3, attempts)
	})

	t.Run("waits on EAGAIN via rawConn.Write", func(t *testing.T) {
		rc := &fakeRawConn{}
		var attempts int
		err := writeRawWithRetry(rc, func(fd int) error {
			attempts++
			if attempts == 1 {
				return unix.EAGAIN
			}
			return nil
		})
		require.NoError(t, err)
		assert.Equal(t, 2, attempts)
		assert.Equal(t, 2, rc.calls)
	})

	t.Run("propagates EMSGSIZE and fatal errors", func(t *testing.T) {
		rc := &fakeRawConn{}
		err := writeRawWithRetry(rc, func(fd int) error { return unix.EMSGSIZE })
		assert.ErrorIs(t, err, unix.EMSGSIZE)

		err = writeRawWithRetry(rc, func(fd int) error { return unix.EINVAL })
		assert.ErrorIs(t, err, unix.EINVAL)
	})

	t.Run("propagates rawConn error", func(t *testing.T) {
		rc := &fakeRawConn{writeErr: net.ErrClosed}
		err := writeRawWithRetry(rc, func(fd int) error { return nil })
		assert.True(t, errors.Is(err, net.ErrClosed))
	})
}

func TestDrainRawConn(t *testing.T) {
	t.Run("empty queue returns nil on EAGAIN or EWOULDBLOCK", func(t *testing.T) {
		for _, emptyErr := range []error{unix.EAGAIN, unix.EWOULDBLOCK} {
			rc := &fakeRawConn{}
			calls := 0
			err := drainRawConn(rc, func(int, []byte) error {
				calls++
				return emptyErr
			}, 4, 4)
			require.NoError(t, err)
			assert.Equal(t, 1, calls)
		}
	})

	t.Run("EINTR retries without consuming packet limit", func(t *testing.T) {
		rc := &fakeRawConn{}
		seq := []error{unix.EINTR, nil, unix.EINTR, nil, unix.EAGAIN}
		idx := 0
		err := drainRawConn(rc, func(int, []byte) error {
			e := seq[idx]
			idx++
			return e
		}, 3, 5)
		require.NoError(t, err)
		assert.Equal(t, len(seq), idx)
	})

	t.Run("fails when EINTR limit is reached", func(t *testing.T) {
		rc := &fakeRawConn{}
		err := drainRawConn(rc, func(int, []byte) error { return unix.EINTR }, 10, 3)
		assert.ErrorContains(t, err, "interrupted 3 times")
	})

	t.Run("fails with errStartupDrainLimit when packet limit is reached", func(t *testing.T) {
		rc := &fakeRawConn{}
		err := drainRawConn(rc, func(int, []byte) error { return nil }, 3, 5)
		assert.ErrorIs(t, err, errStartupDrainLimit)
	})

	t.Run("propagates unexpected recv error", func(t *testing.T) {
		rc := &fakeRawConn{}
		err := drainRawConn(rc, func(int, []byte) error { return unix.EINVAL }, 10, 5)
		assert.ErrorIs(t, err, unix.EINVAL)
	})

	t.Run("propagates rawConn Control error", func(t *testing.T) {
		rc := &fakeRawConn{controlErr: net.ErrClosed}
		err := drainRawConn(rc, func(int, []byte) error { return nil }, 10, 5)
		assert.ErrorIs(t, err, net.ErrClosed)
	})
}

func TestListenAndDialReturnUntypedNilOnError(t *testing.T) {
	conn, err := Listen(&net.UDPAddr{Port: -1}, Options{})
	require.Error(t, err)
	require.True(t, conn == nil, "Listen must return untyped nil on error, got %T", conn)

	conn, err = Dial(nil, Options{})
	require.Error(t, err)
	require.True(t, conn == nil, "Dial must return untyped nil on error, got %T", conn)
}
