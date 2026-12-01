//go:build !linux

package faketcp

import "net"

func Dial(_ *net.UDPAddr, _ Options) (net.PacketConn, error) {
	return nil, ErrUnsupported
}

func Listen(_ *net.UDPAddr, _ Options) (net.PacketConn, error) {
	return nil, ErrUnsupported
}
