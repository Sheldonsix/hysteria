package faketcp

import (
	"encoding/binary"
	"errors"
	"net/netip"
)

const (
	flagFIN uint8 = 1 << 0
	flagSYN uint8 = 1 << 1
	flagRST uint8 = 1 << 2
	flagPSH uint8 = 1 << 3
	flagACK uint8 = 1 << 4

	tcpHeaderMinLen = 20
	synHeaderLen    = 40
	dataHeaderLen   = 32

	defaultWindow uint16 = 64240
	ipv4MSS       uint16 = 1460
	ipv6MSS       uint16 = 1440
	windowScale   uint8  = 7

	tcpOptEOL       uint8 = 0
	tcpOptNOP       uint8 = 1
	tcpOptMSS       uint8 = 2
	tcpOptWScale    uint8 = 3
	tcpOptSACKPerm  uint8 = 4
	tcpOptTimestamp uint8 = 8

	packetBufSize = 4096
)

var (
	errShortSegment    = errors.New("faketcp: tcp segment too short")
	errInvalidOffset   = errors.New("faketcp: invalid tcp data offset")
	errInvalidChecksum = errors.New("faketcp: invalid tcp checksum")
	errBufferTooSmall  = errors.New("faketcp: destination buffer too small")
	errInvalidIPPair   = errors.New("faketcp: invalid or mismatched ip addresses")
)

type tcpSegment struct {
	SrcPort uint16
	DstPort uint16
	Seq     uint32
	Ack     uint32
	Flags   uint8
	Window  uint16
	TSval   uint32
	TSecr   uint32
	HasTS   bool
	Payload []byte
}

func headerLenForFlags(flags uint8) int {
	if flags&flagSYN != 0 {
		return synHeaderLen
	}
	return dataHeaderLen
}

// encodeSegment serializes seg into dst and returns the populated slice.
// When checksumOffload is true (Linux IPv6 with IPV6_CHECKSUM=16), checksum
// bytes 16..17 are left zeroed for the kernel to populate.
func encodeSegment(dst []byte, seg tcpSegment, srcIP, dstIP netip.Addr, isIPv6, checksumOffload bool) ([]byte, error) {
	hdrLen := headerLenForFlags(seg.Flags)
	totalLen := hdrLen + len(seg.Payload)
	if len(dst) < totalLen {
		return nil, errBufferTooSmall
	}
	out := dst[:totalLen]

	window := seg.Window
	if window == 0 {
		window = defaultWindow
	}

	binary.BigEndian.PutUint16(out[0:2], seg.SrcPort)
	binary.BigEndian.PutUint16(out[2:4], seg.DstPort)
	binary.BigEndian.PutUint32(out[4:8], seg.Seq)
	binary.BigEndian.PutUint32(out[8:12], seg.Ack)
	out[12] = byte((hdrLen / 4) << 4)
	out[13] = seg.Flags
	binary.BigEndian.PutUint16(out[14:16], window)
	out[16] = 0
	out[17] = 0
	out[18] = 0
	out[19] = 0

	if seg.Flags&flagSYN != 0 {
		// 20-byte Linux-style SYN options: MSS(4) + SACKPerm(2) + Timestamps(10) + NOP(1) + WScale(3)
		mss := ipv4MSS
		if isIPv6 {
			mss = ipv6MSS
		}
		out[20] = tcpOptMSS
		out[21] = 4
		binary.BigEndian.PutUint16(out[22:24], mss)
		out[24] = tcpOptSACKPerm
		out[25] = 2
		out[26] = tcpOptTimestamp
		out[27] = 10
		binary.BigEndian.PutUint32(out[28:32], seg.TSval)
		binary.BigEndian.PutUint32(out[32:36], seg.TSecr)
		out[36] = tcpOptNOP
		out[37] = tcpOptWScale
		out[38] = 3
		out[39] = windowScale
	} else {
		// 12-byte Linux-style established options: NOP(1) + NOP(1) + Timestamps(10)
		out[20] = tcpOptNOP
		out[21] = tcpOptNOP
		out[22] = tcpOptTimestamp
		out[23] = 10
		binary.BigEndian.PutUint32(out[24:28], seg.TSval)
		binary.BigEndian.PutUint32(out[28:32], seg.TSecr)
	}

	if len(seg.Payload) > 0 {
		copy(out[hdrLen:], seg.Payload)
	}

	if !checksumOffload {
		csum, err := tcpChecksum(srcIP, dstIP, out)
		if err != nil {
			return nil, err
		}
		binary.BigEndian.PutUint16(out[16:18], csum)
	}

	return out, nil
}

// decodeSegment parses a raw TCP segment (without IP header).
// When checksumOffload is false, the TCP checksum is verified using srcIP/dstIP.
func decodeSegment(raw []byte, srcIP, dstIP netip.Addr, checksumOffload bool) (tcpSegment, error) {
	if len(raw) < tcpHeaderMinLen {
		return tcpSegment{}, errShortSegment
	}
	dataOffset := int(raw[12]>>4) * 4
	if dataOffset < tcpHeaderMinLen || dataOffset > len(raw) {
		return tcpSegment{}, errInvalidOffset
	}
	if !checksumOffload {
		csum, err := tcpChecksum(srcIP, dstIP, raw)
		if err != nil {
			return tcpSegment{}, err
		}
		if csum != 0 {
			return tcpSegment{}, errInvalidChecksum
		}
	}

	seg := tcpSegment{
		SrcPort: binary.BigEndian.Uint16(raw[0:2]),
		DstPort: binary.BigEndian.Uint16(raw[2:4]),
		Seq:     binary.BigEndian.Uint32(raw[4:8]),
		Ack:     binary.BigEndian.Uint32(raw[8:12]),
		Flags:   raw[13],
		Window:  binary.BigEndian.Uint16(raw[14:16]),
		Payload: raw[dataOffset:],
	}

	// Parse TCP options defensively for Timestamps.
	opts := raw[tcpHeaderMinLen:dataOffset]
	for i := 0; i < len(opts); {
		kind := opts[i]
		if kind == tcpOptEOL {
			break
		}
		if kind == tcpOptNOP {
			i++
			continue
		}
		if i+1 >= len(opts) {
			break
		}
		optLen := int(opts[i+1])
		if optLen < 2 || i+optLen > len(opts) {
			break
		}
		if kind == tcpOptTimestamp && optLen == 10 {
			seg.TSval = binary.BigEndian.Uint32(opts[i+2 : i+6])
			seg.TSecr = binary.BigEndian.Uint32(opts[i+6 : i+10])
			seg.HasTS = true
		}
		i += optLen
	}

	return seg, nil
}

// tcpChecksum computes the RFC 793 / RFC 2460 TCP checksum over the pseudo-header and segment.
// For TX, bytes 16..17 of segment must be zero. For RX verification, a valid segment yields 0.
func tcpChecksum(srcIP, dstIP netip.Addr, segment []byte) (uint16, error) {
	srcIP = srcIP.Unmap()
	dstIP = dstIP.Unmap()
	if !srcIP.IsValid() || !dstIP.IsValid() || srcIP.Is4() != dstIP.Is4() {
		return 0, errInvalidIPPair
	}

	var sum uint32
	if srcIP.Is4() {
		s := srcIP.As4()
		d := dstIP.As4()
		sum += uint32(binary.BigEndian.Uint16(s[0:2]))
		sum += uint32(binary.BigEndian.Uint16(s[2:4]))
		sum += uint32(binary.BigEndian.Uint16(d[0:2]))
		sum += uint32(binary.BigEndian.Uint16(d[2:4]))
		sum += 6 // IPPROTO_TCP
		sum += uint32(len(segment))
	} else {
		s := srcIP.As16()
		d := dstIP.As16()
		for i := 0; i < 16; i += 2 {
			sum += uint32(binary.BigEndian.Uint16(s[i : i+2]))
			sum += uint32(binary.BigEndian.Uint16(d[i : i+2]))
		}
		segLen := uint32(len(segment))
		sum += segLen >> 16
		sum += segLen & 0xffff
		sum += 6 // IPPROTO_TCP
	}

	n := len(segment)
	for i := 0; i+1 < n; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(segment[i : i+2]))
	}
	if n%2 == 1 {
		sum += uint32(segment[n-1]) << 8
	}

	for sum > 0xffff {
		sum = (sum >> 16) + (sum & 0xffff)
	}
	return ^uint16(sum), nil
}
