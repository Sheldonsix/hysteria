package faketcp

import (
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTCPEncodeDecodeIPv4RoundTrip(t *testing.T) {
	srcIP := netip.MustParseAddr("192.0.2.10")
	dstIP := netip.MustParseAddr("198.51.100.20")

	cases := []struct {
		name      string
		seg       tcpSegment
		wantHdrSz int
	}{
		{
			name: "SYN",
			seg: tcpSegment{
				SrcPort: 54321,
				DstPort: 443,
				Seq:     0x11223344,
				Flags:   flagSYN,
				TSval:   123456,
			},
			wantHdrSz: synHeaderLen,
		},
		{
			name: "SYN-ACK",
			seg: tcpSegment{
				SrcPort: 443,
				DstPort: 54321,
				Seq:     0x55667788,
				Ack:     0x11223345,
				Flags:   flagSYN | flagACK,
				TSval:   654321,
				TSecr:   123456,
			},
			wantHdrSz: synHeaderLen,
		},
		{
			name: "ACK",
			seg: tcpSegment{
				SrcPort: 54321,
				DstPort: 443,
				Seq:     0x11223345,
				Ack:     0x55667789,
				Flags:   flagACK,
				TSval:   123460,
				TSecr:   654321,
			},
			wantHdrSz: dataHeaderLen,
		},
		{
			name: "PSH-ACK odd payload",
			seg: tcpSegment{
				SrcPort: 54321,
				DstPort: 443,
				Seq:     0x11223345,
				Ack:     0x55667789,
				Flags:   flagPSH | flagACK,
				TSval:   123500,
				TSecr:   654321,
				Payload: []byte("hello hysteria faketcp!"), // 23 bytes (odd)
			},
			wantHdrSz: dataHeaderLen,
		},
		{
			name: "FIN-ACK",
			seg: tcpSegment{
				SrcPort: 54321,
				DstPort: 443,
				Seq:     0x1122335c,
				Ack:     0x55667789,
				Flags:   flagFIN | flagACK,
				TSval:   123600,
				TSecr:   654321,
			},
			wantHdrSz: dataHeaderLen,
		},
	}

	buf := make([]byte, packetBufSize)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := encodeSegment(buf, tc.seg, srcIP, dstIP, false, false)
			require.NoError(t, err)
			assert.Equal(t, tc.wantHdrSz+len(tc.seg.Payload), len(raw))
			assert.NotEqual(t, uint16(0), binary.BigEndian.Uint16(raw[16:18]))

			// Verify MSS option on SYN/SYN-ACK is IPv4 MSS.
			if tc.seg.Flags&flagSYN != 0 {
				assert.Equal(t, ipv4MSS, binary.BigEndian.Uint16(raw[22:24]))
			}

			got, err := decodeSegment(raw, srcIP, dstIP, false)
			require.NoError(t, err)
			assert.Equal(t, tc.seg.SrcPort, got.SrcPort)
			assert.Equal(t, tc.seg.DstPort, got.DstPort)
			assert.Equal(t, tc.seg.Seq, got.Seq)
			assert.Equal(t, tc.seg.Ack, got.Ack)
			assert.Equal(t, tc.seg.Flags, got.Flags)
			assert.Equal(t, defaultWindow, got.Window)
			assert.True(t, got.HasTS)
			assert.Equal(t, tc.seg.TSval, got.TSval)
			assert.Equal(t, tc.seg.TSecr, got.TSecr)
			if len(tc.seg.Payload) == 0 {
				assert.Empty(t, got.Payload)
			} else {
				assert.Equal(t, tc.seg.Payload, got.Payload)
			}
		})
	}
}

func TestTCPEncodeDecodeIPv6AndOffload(t *testing.T) {
	srcIP := netip.MustParseAddr("2001:db8::1")
	dstIP := netip.MustParseAddr("2001:db8::2")
	seg := tcpSegment{
		SrcPort: 12345,
		DstPort: 443,
		Seq:     100,
		Ack:     200,
		Flags:   flagSYN | flagACK,
		TSval:   42,
		TSecr:   21,
	}

	buf := make([]byte, packetBufSize)

	// Without offload: Go computes IPv6 pseudo-header checksum and verifies it.
	raw, err := encodeSegment(buf, seg, srcIP, dstIP, true, false)
	require.NoError(t, err)
	assert.Equal(t, ipv6MSS, binary.BigEndian.Uint16(raw[22:24]))
	assert.NotEqual(t, uint16(0), binary.BigEndian.Uint16(raw[16:18]))

	got, err := decodeSegment(raw, srcIP, dstIP, false)
	require.NoError(t, err)
	assert.Equal(t, seg.Seq, got.Seq)
	assert.Equal(t, seg.TSval, got.TSval)

	// With offload (Linux IPv6 IPV6_CHECKSUM=16): bytes 16..17 MUST remain zeroed.
	rawOffload, err := encodeSegment(buf, seg, netip.Addr{}, dstIP, true, true)
	require.NoError(t, err)
	assert.Equal(t, uint16(0), binary.BigEndian.Uint16(rawOffload[16:18]))

	gotOffload, err := decodeSegment(rawOffload, netip.Addr{}, dstIP, true)
	require.NoError(t, err)
	assert.Equal(t, seg.Seq, gotOffload.Seq)
}

func TestTCPDecodeRejectsMalformed(t *testing.T) {
	srcIP := netip.MustParseAddr("192.0.2.1")
	dstIP := netip.MustParseAddr("192.0.2.2")

	// Too short
	_, err := decodeSegment(make([]byte, 19), srcIP, dstIP, false)
	assert.ErrorIs(t, err, errShortSegment)

	// Data offset < 20
	badOff := make([]byte, 20)
	badOff[12] = 4 << 4 // 16 bytes
	_, err = decodeSegment(badOff, srcIP, dstIP, true)
	assert.ErrorIs(t, err, errInvalidOffset)

	// Data offset > len(raw)
	badOff[12] = 10 << 4 // 40 bytes in 20-byte slice
	_, err = decodeSegment(badOff, srcIP, dstIP, true)
	assert.ErrorIs(t, err, errInvalidOffset)

	// Corrupted checksum
	buf := make([]byte, packetBufSize)
	raw, err := encodeSegment(buf, tcpSegment{
		SrcPort: 1000,
		DstPort: 443,
		Flags:   flagPSH | flagACK,
		Payload: []byte("abc"),
	}, srcIP, dstIP, false, false)
	require.NoError(t, err)
	raw[len(raw)-1] ^= 0x01
	_, err = decodeSegment(raw, srcIP, dstIP, false)
	assert.ErrorIs(t, err, errInvalidChecksum)

	// IPv4-mapped IPv6 addresses should unmap cleanly and match IPv4 checksum.
	mappedSrc := netip.MustParseAddr("::ffff:192.0.2.1")
	rawValid, err := encodeSegment(buf, tcpSegment{
		SrcPort: 1000,
		DstPort: 443,
		Flags:   flagACK,
	}, mappedSrc, dstIP, false, false)
	require.NoError(t, err)
	_, err = decodeSegment(rawValid, srcIP, dstIP, false)
	require.NoError(t, err)
}

func TestTCPChecksumKnownVector(t *testing.T) {
	// RFC-style known TCP SYN vector:
	// src=192.168.1.1 dst=192.168.1.2 sport=12345 dport=80 seq=1 flags=SYN win=65535 (20B)
	src := netip.MustParseAddr("192.168.1.1")
	dst := netip.MustParseAddr("192.168.1.2")
	seg := make([]byte, 20)
	binary.BigEndian.PutUint16(seg[0:2], 12345)
	binary.BigEndian.PutUint16(seg[2:4], 80)
	binary.BigEndian.PutUint32(seg[4:8], 1)
	seg[12] = 5 << 4
	seg[13] = flagSYN
	binary.BigEndian.PutUint16(seg[14:16], 65535)

	csum, err := tcpChecksum(src, dst, seg)
	require.NoError(t, err)
	assert.Equal(t, uint16(0xfc04), csum)
	binary.BigEndian.PutUint16(seg[16:18], csum)

	// Re-computing over segment containing checksum must yield 0.
	verify, err := tcpChecksum(src, dst, seg)
	require.NoError(t, err)
	assert.Equal(t, uint16(0), verify)
}
