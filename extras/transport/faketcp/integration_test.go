package faketcp

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/apernet/hysteria/core/v2/client"
	"github.com/apernet/hysteria/core/v2/server"
	"github.com/apernet/hysteria/extras/v2/auth"
	"github.com/apernet/hysteria/extras/v2/obfs"
)

type staticConnFactory struct {
	conn net.PacketConn
}

func (f *staticConnFactory) New(net.Addr) (net.PacketConn, error) {
	return f.conn, nil
}

func generateSelfSignedCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "faketcp.test"},
		DNSNames:     []string{"faketcp.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
	}
}

func TestIntegrationHysteriaOverFakeTCP(t *testing.T) {
	for _, obfsMode := range []string{"plain", "salamander", "gecko"} {
		t.Run(obfsMode, func(t *testing.T) {
			cert := generateSelfSignedCert(t)
			cIP := netip.MustParseAddr("192.0.2.50")
			sIP := netip.MustParseAddr("198.51.100.50")
			cw, sw := newMemWirePair(cIP, sIP, 45678, 443, false)

			var srvPktConn net.PacketConn = listenWithWires([]packetWire{sw}, sw.LocalAddr(), true, false, Options{})
			switch obfsMode {
			case "salamander":
				var err error
				srvPktConn, err = obfs.WrapPacketConnSalamander(srvPktConn, []byte("faketcp-test-psk"))
				require.NoError(t, err)
			case "gecko":
				var err error
				srvPktConn, err = obfs.WrapPacketConnGecko(srvPktConn, obfs.GeckoOptions{Password: []byte("faketcp-test-psk")})
				require.NoError(t, err)
			}

			srv, err := server.NewServer(&server.Config{
				TLSConfig: server.TLSConfig{
					Certificates: []tls.Certificate{cert},
				},
				QUICConfig: server.QUICConfig{
					DisableGSO:              true,
					DisablePathMTUDiscovery: true,
					InitialPacketSize:       1200,
				},
				Conn:          srvPktConn,
				Authenticator: &auth.PasswordAuthenticator{Password: "secret123"},
			})
			require.NoError(t, err)
			go func() {
				_ = srv.Serve()
			}()
			defer srv.Close()

			var cliPktConn net.PacketConn
			cliPktConn, err = dialWithWire(cw, cIP, netip.AddrPortFrom(sIP, 443), Options{HandshakeTimeout: 2 * time.Second})
			require.NoError(t, err)
			switch obfsMode {
			case "salamander":
				cliPktConn, err = obfs.WrapPacketConnSalamander(cliPktConn, []byte("faketcp-test-psk"))
				require.NoError(t, err)
			case "gecko":
				cliPktConn, err = obfs.WrapPacketConnGecko(cliPktConn, obfs.GeckoOptions{Password: []byte("faketcp-test-psk")})
				require.NoError(t, err)
			}

			cli, info, err := client.NewClient(&client.Config{
				ConnFactory: &staticConnFactory{conn: cliPktConn},
				ServerAddr:  sw.LocalAddr(),
				Auth:        "secret123",
				TLSConfig: client.TLSConfig{
					ServerName:         "faketcp.test",
					InsecureSkipVerify: true,
				},
				QUICConfig: client.QUICConfig{
					DisableGSO:              true,
					DisablePathMTUDiscovery: true,
					DisableChromeParrot:     true,
					InitialPacketSize:       1200,
				},
			})
			require.NoError(t, err)
			defer cli.Close()
			assert.True(t, info.UDPEnabled)

			// 1. Verify TCP echo through Hysteria over FakeTCP.
			tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			defer tcpLn.Close()
			go func() {
				conn, aerr := tcpLn.Accept()
				if aerr != nil {
					return
				}
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}()

			proxyTCP, err := cli.TCP(tcpLn.Addr().String())
			require.NoError(t, err)
			defer proxyTCP.Close()

			msg := []byte("hello hysteria2 tcp over faketcp")
			_, err = proxyTCP.Write(msg)
			require.NoError(t, err)
			got := make([]byte, len(msg))
			_, err = io.ReadFull(proxyTCP, got)
			require.NoError(t, err)
			assert.Equal(t, msg, got)

			// 2. Verify UDP datagram echo through Hysteria over FakeTCP.
			udpEcho, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
			require.NoError(t, err)
			defer udpEcho.Close()
			go func() {
				buf := make([]byte, 2048)
				for {
					n, addr, rerr := udpEcho.ReadFromUDP(buf)
					if rerr != nil {
						return
					}
					_, _ = udpEcho.WriteToUDP(buf[:n], addr)
				}
			}()

			proxyUDP, err := cli.UDP()
			require.NoError(t, err)
			defer proxyUDP.Close()

			udpMsg := []byte("hello hysteria2 udp datagram over faketcp")
			require.NoError(t, proxyUDP.Send(udpMsg, udpEcho.LocalAddr().String()))
			recvData, _, err := proxyUDP.Receive()
			require.NoError(t, err)
			assert.Equal(t, udpMsg, recvData)
		})
	}
}
