//go:build linux

package cmd

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/apernet/hysteria/core/v2/client"
	"github.com/apernet/hysteria/core/v2/server"
	"github.com/apernet/hysteria/extras/v2/auth"
	"github.com/apernet/hysteria/extras/v2/transport/faketcp"
)

const (
	ftcpIntPort            = "4433"
	ftcpIntPassword        = "faketcp-netns-password"
	ftcpIntObfsPSK         = "faketcp-netns-obfs-psk"
	ftcpIntReadyPfx        = "HY_FTCP_READY "
	ftcpIntClientActive    = "HY_FTCP_CLIENT_ACTIVE"
	ftcpIntServerStatsPfx  = "HY_FTCP_SERVER_STATS "
	ftcpIntClientStatsPfx  = "HY_FTCP_CLIENT_STATS "
	ftcpIntGeckoBoundary   = 1208
	ftcpIntExecTimeout     = 15 * time.Second
	ftcpIntClientTimeout   = 45 * time.Second
	ftcpIntServerReadyTTL  = 15 * time.Second
	ftcpIntStopTimeout     = 10 * time.Second
	ftcpIntKillWaitTimeout = 5 * time.Second
	ftcpIntMaxStdoutLog    = 256 * 1024
	ftcpIntMaxLineLen      = 4096
	ftcpIntCloseSettle     = 50 * time.Millisecond
)

type observerStats struct {
	v4Total int64
	v6Total int64
	v4RST   int64
	v6RST   int64
	obsErr  string
	reason  string
}

// Run a compiled cmd test binary as root with HYSTERIA_FAKETCP_INTEGRATION=1.
// All namespaces, veth links (MTU 1280), raw sockets, and firewall rules are
// isolated inside per-case temporary network namespaces; the host is never modified.
func TestFakeTCPLinuxIntegration(t *testing.T) {
	if os.Getenv("HYSTERIA_FAKETCP_INTEGRATION") != "1" {
		t.Skip("set HYSTERIA_FAKETCP_INTEGRATION=1 to run privileged Linux FakeTCP integration tests")
	}
	require.Equal(t, 0, os.Geteuid(), "network namespace tests require root")
	for _, tool := range []string{"ip", "nft", "iptables", "ip6tables", "iptables-save", "ip6tables-save"} {
		_, err := exec.LookPath(tool)
		require.NoError(t, err)
	}

	var caseIdx atomic.Int32
	cases := []struct {
		backend string
		obfs    string
	}{
		{backend: "nftables", obfs: "plain"},
		{backend: "nftables", obfs: "salamander"},
		{backend: "nftables", obfs: "gecko"},
		{backend: "iptables", obfs: "plain"},
		{backend: "iptables", obfs: "salamander"},
		{backend: "iptables", obfs: "gecko"},
	}

	for _, tc := range cases {
		t.Run(tc.backend+"/"+tc.obfs, func(t *testing.T) {
			serverNS, clientNS := setupFakeTCPTestNamespaces(t, int(caseIdx.Add(1)))
			srv := startFakeTCPServerHelper(t, serverNS, tc.backend, tc.obfs, false, false)
			assertServerFirewallPresent(t, serverNS, tc.backend, ftcpIntPort)

			for _, target := range []struct {
				name   string
				addr   string
				ip     string
				isIPv6 bool
			}{
				{name: "ipv4", addr: "192.0.2.1:" + ftcpIntPort, ip: "192.0.2.1", isIPv6: false},
				{name: "ipv6", addr: "[fd00:10::1]:" + ftcpIntPort, ip: "fd00:10::1", isIPv6: true},
			} {
				t.Run(target.name, func(t *testing.T) {
					cli := startFakeTCPClientHelper(t, clientNS, tc.backend, tc.obfs, target.addr, srv.tcpEchoAddr, srv.udpEchoAddr, false)
					cli.waitActive(t)
					assertClientFirewallPresent(t, clientNS, tc.backend, target.ip, ftcpIntPort, target.isIPv6)

					stats := cli.finishClient(t)
					require.Empty(t, stats.obsErr, "client RST observer error (%s/%s/%s)", tc.backend, tc.obfs, target.name)
					if target.isIPv6 {
						require.Greater(t, stats.v6Total, int64(0), "client observer did not capture any IPv6 TCP packets")
						require.Zero(t, stats.v6RST, "client observed unexpected IPv6 RST from server")
					} else {
						require.Greater(t, stats.v4Total, int64(0), "client observer did not capture any IPv4 TCP packets")
						require.Zero(t, stats.v4RST, "client observed unexpected IPv4 RST from server")
					}
					assertFirewallCleaned(t, clientNS, tc.backend, "--dport", ftcpIntPort)
				})
			}

			srvStats := srv.stopServer(t, false)
			require.Empty(t, srvStats.obsErr, "server RST observer error (%s/%s)", tc.backend, tc.obfs)
			require.Equal(t, "stdin", srvStats.reason)
			require.Greater(t, srvStats.v4Total, int64(0), "server observer did not capture any IPv4 TCP packets")
			require.Greater(t, srvStats.v6Total, int64(0), "server observer did not capture any IPv6 TCP packets")
			require.Zero(t, srvStats.v4RST, "server observed unexpected IPv4 RST from client")
			require.Zero(t, srvStats.v6RST, "server observed unexpected IPv6 RST from client")
			assertFirewallCleaned(t, serverNS, tc.backend, "--sport", ftcpIntPort)
		})
	}

	t.Run("signal-shutdown", func(t *testing.T) {
		serverNS, _ := setupFakeTCPTestNamespaces(t, int(caseIdx.Add(1)))
		// Keep production Cleanup ownership attached to server.NewServer here so
		// SIGINT -> srv.Close() -> Cleanup.Close() is tested end-to-end.
		srv := startFakeTCPServerHelper(t, serverNS, "nftables", "salamander", false, true)
		assertServerFirewallPresent(t, serverNS, "nftables", ftcpIntPort)

		// Keep stdin open and verify SIGINT alone is delivered, handled, and cleans up rules.
		srvStats := srv.stopServer(t, true)
		require.Empty(t, srvStats.obsErr)
		require.Equal(t, "signal", srvStats.reason, "expected server helper to exit due to SIGINT")
		assertFirewallCleaned(t, serverNS, "nftables", "--sport", ftcpIntPort)
	})

	t.Run("rst-observer-sanity", func(t *testing.T) {
		t.Run("client-no-fw-server-sees-v4-and-v6-rst", func(t *testing.T) {
			serverNS, clientNS := setupFakeTCPTestNamespaces(t, int(caseIdx.Add(1)))
			srv := startFakeTCPServerHelper(t, serverNS, "nftables", "plain", false, false)

			for _, addr := range []string{"192.0.2.1:" + ftcpIntPort, "[fd00:10::1]:" + ftcpIntPort} {
				cli := startFakeTCPClientHelper(t, clientNS, "nftables", "plain", addr, srv.tcpEchoAddr, srv.udpEchoAddr, true)
				cli.waitActive(t)
				cliStats := cli.finishClient(t)
				require.Empty(t, cliStats.obsErr, "client RST observer error for %s", addr)
			}

			srvStats := srv.stopServer(t, false)
			require.Empty(t, srvStats.obsErr)
			require.Greater(t, srvStats.v4RST, int64(0), "expected server observer to detect IPv4 RST when client disableFirewall=true")
			require.Greater(t, srvStats.v6RST, int64(0), "expected server observer to detect IPv6 RST when client disableFirewall=true")
			assertFirewallCleaned(t, serverNS, "nftables", "--sport", ftcpIntPort)
		})

		t.Run("server-no-fw-client-sees-v4-and-v6-rst", func(t *testing.T) {
			serverNS, clientNS := setupFakeTCPTestNamespaces(t, int(caseIdx.Add(1)))
			srv := startFakeTCPServerHelper(t, serverNS, "nftables", "plain", true, false)

			for _, target := range []struct {
				name   string
				addr   string
				isIPv6 bool
			}{
				{name: "ipv4", addr: "192.0.2.1:" + ftcpIntPort, isIPv6: false},
				{name: "ipv6", addr: "[fd00:10::1]:" + ftcpIntPort, isIPv6: true},
			} {
				t.Run(target.name, func(t *testing.T) {
					cli := startFakeTCPClientHelper(t, clientNS, "nftables", "plain", target.addr, srv.tcpEchoAddr, srv.udpEchoAddr, false)
					cli.waitActive(t)
					stats := cli.finishClient(t)
					require.Empty(t, stats.obsErr)
					if target.isIPv6 {
						require.Greater(t, stats.v6RST, int64(0), "expected client observer to detect IPv6 RST when server disableFirewall=true")
					} else {
						require.Greater(t, stats.v4RST, int64(0), "expected client observer to detect IPv4 RST when server disableFirewall=true")
					}
					assertFirewallCleaned(t, clientNS, "nftables", "--dport", ftcpIntPort)
				})
			}

			srvStats := srv.stopServer(t, false)
			require.Empty(t, srvStats.obsErr)
		})
	})

	t.Run("public-listen-dial-untyped-nil", func(t *testing.T) {
		serverNS, _ := setupFakeTCPTestNamespaces(t, int(caseIdx.Add(1)))
		ctx, cancel := context.WithTimeout(context.Background(), ftcpIntClientTimeout)
		defer cancel()
		cmd := exec.CommandContext(ctx, "ip", "netns", "exec", serverNS, os.Args[0], "-test.run=^TestFakeTCPLinuxIntegrationHelper$")
		cmd.Env = append(os.Environ(), "HY_FTCP_HELPER=untyped-nil")
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, "untyped-nil helper failed:\n%s", out)
	})
}

func TestFakeTCPLinuxIntegrationHelper(t *testing.T) {
	role := os.Getenv("HY_FTCP_HELPER")
	if role == "" {
		t.Skip("helper subprocess for TestFakeTCPLinuxIntegration")
	}
	switch role {
	case "server":
		runFakeTCPServerHelperBody(t)
	case "client":
		runFakeTCPClientHelperBody(t)
	case "untyped-nil":
		runFakeTCPUntypedNilHelperBody(t)
	default:
		t.Fatalf("unknown HY_FTCP_HELPER role %q", role)
	}
}

func runFakeTCPUntypedNilHelperBody(t *testing.T) {
	t.Helper()
	wantErr := errors.New("simulated beforeStart failure")
	port, err := strconv.Atoi(ftcpIntPort)
	require.NoError(t, err)

	conn, err := faketcp.Listen(&net.UDPAddr{Port: port}, faketcp.Options{
		BeforeStart: func(faketcp.BoundInfo) error { return wantErr },
	})
	require.ErrorIs(t, err, wantErr)
	require.True(t, conn == nil, "faketcp.Listen must return untyped nil on BeforeStart failure, got %T", conn)

	// Rebinding the same port immediately proves the dummy TCP port reservation was released.
	conn2, err := faketcp.Listen(&net.UDPAddr{Port: port}, faketcp.Options{})
	require.NoError(t, err)
	require.NoError(t, conn2.Close())

	// Dialing an unserved peer port times out and must return untyped nil.
	dconn, err := faketcp.Dial(&net.UDPAddr{IP: net.ParseIP("192.0.2.2"), Port: 44399}, faketcp.Options{
		HandshakeTimeout: 300 * time.Millisecond,
	})
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	require.True(t, dconn == nil, "faketcp.Dial must return untyped nil on handshake timeout, got %T", dconn)
}

func runFakeTCPServerHelperBody(t *testing.T) {
	t.Helper()
	obfsMode := os.Getenv("HY_FTCP_OBFS")
	port, err := strconv.Atoi(os.Getenv("HY_FTCP_PORT"))
	require.NoError(t, err)
	disableFW := os.Getenv("HY_FTCP_SERVER_DISABLE_FW") == "1"
	prodCleanup := os.Getenv("HY_FTCP_SERVER_PROD_CLEANUP") == "1"

	rstObs, err := startRSTObserver(true, uint16(port))
	require.NoError(t, err)
	defer rstObs.Close()

	// Register signal.Stop BEFORE cleanup defers so LIFO runs cleanup while
	// signals are still intercepted and cannot terminate defer cleanup mid-way.
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	cfg := serverConfig{
		Listen: fmt.Sprintf(":%d", port),
		Transport: serverConfigTransport{
			Type:    "faketcp",
			FakeTCP: serverConfigTransportFakeTCP{DisableFirewall: disableFW},
		},
	}
	switch obfsMode {
	case "plain":
	case "salamander":
		cfg.Obfs = serverConfigObfs{
			Type:       "salamander",
			Salamander: serverConfigObfsSalamander{Password: ftcpIntObfsPSK},
		}
	case "gecko":
		cfg.Obfs = serverConfigObfs{
			Type: "gecko",
			Gecko: serverConfigObfsGecko{
				Password:      ftcpIntObfsPSK,
				MinPacketSize: ftcpIntGeckoBoundary,
				MaxPacketSize: ftcpIntGeckoBoundary,
			},
		}
	default:
		t.Fatalf("unsupported obfs mode %q", obfsMode)
	}

	hyCfg := &server.Config{
		TLSConfig: server.TLSConfig{
			Certificates: []tls.Certificate{generateFakeTCPIntegrationCert(t)},
		},
		Authenticator: &auth.PasswordAuthenticator{Password: ftcpIntPassword},
	}
	require.NoError(t, cfg.validateTransport(hyCfg))
	require.NoError(t, cfg.fillConn(hyCfg))
	// Unless exercising the real production srv.Close()->Cleanup.Close() path
	// (signal-shutdown), detach fwCleanup so rules stay active through the 50ms
	// post-close RST observation window before being torn down by defer.
	var fwCleanup io.Closer
	srvOwnsCleanup := false
	if !prodCleanup && hyCfg.Cleanup != nil {
		fwCleanup = hyCfg.Cleanup
		hyCfg.Cleanup = nil
	}
	defer func() {
		if fwCleanup != nil {
			require.NoError(t, fwCleanup.Close())
		}
		if !srvOwnsCleanup && hyCfg.Cleanup != nil {
			require.NoError(t, hyCfg.Cleanup.Close())
		}
	}()
	require.NoError(t, cfg.fillQUICConfig(hyCfg))

	// Dummy TCP socket reservation must prevent other TCP listeners on the same port.
	if conflictLn, err := net.Listen("tcp", fmt.Sprintf(":%d", port)); err == nil {
		_ = conflictLn.Close()
		t.Fatalf("expected TCP port %d to be reserved by faketcp", port)
	} else {
		require.ErrorIs(t, err, syscall.EADDRINUSE, "unexpected conflict error: %v", err)
	}

	srv, err := server.NewServer(hyCfg)
	require.NoError(t, err)
	if prodCleanup {
		// In signal-shutdown, rely exclusively on srv.Close() -> Cleanup.Close()
		// so a missing production Cleanup call cannot be masked by this helper's defer.
		srvOwnsCleanup = true
	}
	closeServerOnce := sync.OnceValue(srv.Close)
	defer func() {
		_ = closeServerOnce()
	}()

	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer tcpLn.Close()
	go serveTCPEcho(tcpLn)

	udpEcho, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	require.NoError(t, err)
	defer udpEcho.Close()
	go serveUDPEcho(udpEcho)

	serveErrCh := make(chan error, 1)
	go func() {
		serveErrCh <- srv.Serve()
	}()

	stdinClosedCh := make(chan struct{})
	go func() {
		_, _ = io.Copy(io.Discard, os.Stdin)
		close(stdinClosedCh)
	}()

	_, err = fmt.Fprintf(os.Stdout, "%s%s %s\n", ftcpIntReadyPfx, tcpLn.Addr().String(), udpEcho.LocalAddr().String())
	require.NoError(t, err)

	reason := ""
	select {
	case <-sigCh:
		reason = "signal"
	case <-stdinClosedCh:
		reason = "stdin"
	case err := <-serveErrCh:
		reason = "serve"
		if err != nil && !errors.Is(err, net.ErrClosed) {
			t.Fatalf("server exited unexpectedly: %v", err)
		}
	}

	// Shut down server BEFORE stopping observer. When !prodCleanup, detached
	// fwCleanup keeps server anti-RST rules active throughout the settle window.
	require.NoError(t, closeServerOnce())
	if !prodCleanup {
		time.Sleep(ftcpIntCloseSettle)
	}
	rstObs.Close()
	v4Total, v6Total, v4RST, v6RST, obsErr := rstObs.Stats()
	errStr := ""
	if obsErr != nil {
		errStr = url.QueryEscape(obsErr.Error())
	}
	_, err = fmt.Fprintf(os.Stdout, "%sv4Total=%d v6Total=%d v4RST=%d v6RST=%d err=%s reason=%s\n",
		ftcpIntServerStatsPfx, v4Total, v6Total, v4RST, v6RST, errStr, reason)
	require.NoError(t, err)
}

func runFakeTCPClientHelperBody(t *testing.T) {
	t.Helper()
	obfsMode := os.Getenv("HY_FTCP_OBFS")
	serverAddr := os.Getenv("HY_FTCP_SERVER")
	tcpEchoAddr := os.Getenv("HY_FTCP_TCP_ECHO")
	udpEchoAddr := os.Getenv("HY_FTCP_UDP_ECHO")
	disableFW := os.Getenv("HY_FTCP_DISABLE_FW") == "1"

	_, portStr, err := net.SplitHostPort(serverAddr)
	require.NoError(t, err)
	port, err := strconv.Atoi(portStr)
	require.NoError(t, err)

	rstObs, err := startRSTObserver(false, uint16(port))
	require.NoError(t, err)
	defer rstObs.Close()

	fwMgr := newFakeTCPFirewallManager(disableFW)
	defer func() {
		require.NoError(t, fwMgr.Close())
	}()

	cfg := clientConfig{
		Server: serverAddr,
		Auth:   ftcpIntPassword,
		Transport: clientConfigTransport{
			Type: "faketcp",
			FakeTCP: clientConfigTransportFakeTCP{
				HandshakeTimeout: 5 * time.Second,
				DisableFirewall:  disableFW,
			},
		},
		TLS: clientConfigTLS{
			SNI:      "faketcp.test",
			Insecure: true,
		},
	}
	switch obfsMode {
	case "plain":
	case "salamander":
		cfg.Obfs = clientConfigObfs{
			Type:       "salamander",
			Salamander: clientConfigObfsSalamander{Password: ftcpIntObfsPSK},
		}
	case "gecko":
		cfg.Obfs = clientConfigObfs{
			Type: "gecko",
			Gecko: clientConfigObfsGecko{
				Password:      ftcpIntObfsPSK,
				MinPacketSize: ftcpIntGeckoBoundary,
				MaxPacketSize: ftcpIntGeckoBoundary,
			},
		}
	default:
		t.Fatalf("unsupported obfs mode %q", obfsMode)
	}

	hyCfg, err := cfg.configWithFakeTCPFW(fwMgr)
	require.NoError(t, err)

	cli, info, err := client.NewClient(hyCfg)
	require.NoError(t, err)
	closeClientOnce := sync.OnceValue(cli.Close)
	defer func() {
		_ = closeClientOnce()
	}()
	require.True(t, info.UDPEnabled)

	// 16 KiB TCP echo forces full 1200B QUIC packets across the 1280B MTU veth link.
	proxyTCP, err := cli.TCP(tcpEchoAddr)
	require.NoError(t, err)
	defer proxyTCP.Close()
	require.NoError(t, proxyTCP.SetDeadline(time.Now().Add(10*time.Second)))

	tcpPayload := makeTestPattern(16 * 1024)
	writeErrCh := make(chan error, 1)
	go func() {
		_, werr := proxyTCP.Write(tcpPayload)
		writeErrCh <- werr
	}()
	tcpGot := make([]byte, len(tcpPayload))
	_, err = io.ReadFull(proxyTCP, tcpGot)
	require.NoError(t, err)
	require.NoError(t, <-writeErrCh)
	require.True(t, bytes.Equal(tcpPayload, tcpGot), "TCP echo payload mismatch")

	// UDP datagram echo (both small and 1000B payloads).
	proxyUDP, err := cli.UDP()
	require.NoError(t, err)
	defer proxyUDP.Close()

	for _, size := range []int{32, 1000} {
		udpPayload := makeTestPattern(size)
		require.NoError(t, proxyUDP.Send(udpPayload, udpEchoAddr))
		type udpResult struct {
			data []byte
			err  error
		}
		resCh := make(chan udpResult, 1)
		go func() {
			data, _, rerr := proxyUDP.Receive()
			resCh <- udpResult{data: data, err: rerr}
		}()
		select {
		case res := <-resCh:
			require.NoError(t, res.err)
			require.True(t, bytes.Equal(udpPayload, res.data), "UDP echo payload mismatch (size=%d)", size)
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for UDP echo (size=%d)", size)
		}
	}

	// Hold client open until parent inspects active firewall rules (installed
	// solely by production client.NewClient) and closes stdin.
	_, err = fmt.Fprintln(os.Stdout, ftcpIntClientActive)
	require.NoError(t, err)
	_, _ = io.Copy(io.Discard, os.Stdin)

	// Acquire an extra firewall ref AFTER parent verified production rules are
	// active so rules stay installed across closeClientOnce() and the 50ms
	// post-close RST observation window, not dropped early when the conn ref hits zero.
	extraRelease := func() {}
	if !disableFW {
		remoteUDP, rerr := net.ResolveUDPAddr("udp", serverAddr)
		require.NoError(t, rerr)
		var aerr error
		extraRelease, aerr = fwMgr.Acquire(remoteUDP)
		require.NoError(t, aerr)
		defer extraRelease()
	}

	// Close client (sending FIN|ACK) while observer and extra firewall ref are active.
	require.NoError(t, closeClientOnce())
	time.Sleep(ftcpIntCloseSettle)
	rstObs.Close()
	extraRelease()
	v4Total, v6Total, v4RST, v6RST, obsErr := rstObs.Stats()
	errStr := ""
	if obsErr != nil {
		errStr = url.QueryEscape(obsErr.Error())
	}
	_, err = fmt.Fprintf(os.Stdout, "%sv4Total=%d v6Total=%d v4RST=%d v6RST=%d err=%s\n",
		ftcpIntClientStatsPfx, v4Total, v6Total, v4RST, v6RST, errStr)
	require.NoError(t, err)
}

type helperProc struct {
	cmd         *exec.Cmd
	stdin       io.WriteCloser
	stdoutBuf   cappedBuffer
	stderrBuf   cappedBuffer
	readyCh     chan string
	drainDoneCh chan struct{}
	waitOnce    sync.Once
	waitDone    chan error
	stopped     bool

	tcpEchoAddr string
	udpEchoAddr string
}

type cappedBuffer struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	truncated bool
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	rem := ftcpIntMaxStdoutLog - b.buf.Len()
	if rem <= 0 {
		b.truncated = true
		return len(p), nil
	}
	if len(p) > rem {
		b.buf.Write(p[:rem])
		b.truncated = true
		return len(p), nil
	}
	b.buf.Write(p)
	return len(p), nil
}

func (b *cappedBuffer) WriteLine(s string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.buf.Len()+len(s)+1 > ftcpIntMaxStdoutLog {
		b.truncated = true
		return
	}
	b.buf.WriteString(s)
	b.buf.WriteByte('\n')
}

func (b *cappedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.truncated {
		return b.buf.String() + "... (truncated)\n"
	}
	return b.buf.String()
}

func startHelperProc(t *testing.T, ns string, env []string, readyPrefix string) *helperProc {
	t.Helper()
	cmd := exec.Command("ip", "netns", "exec", ns, os.Args[0], "-test.run=^TestFakeTCPLinuxIntegrationHelper$")
	cmd.Env = append(os.Environ(), env...)
	stdin, err := cmd.StdinPipe()
	require.NoError(t, err)
	stdout, err := cmd.StdoutPipe()
	require.NoError(t, err)

	h := &helperProc{
		cmd:         cmd,
		stdin:       stdin,
		readyCh:     make(chan string, 1),
		drainDoneCh: make(chan struct{}),
		waitDone:    make(chan error, 1),
	}
	cmd.Stderr = &h.stderrBuf
	require.NoError(t, cmd.Start())
	t.Cleanup(func() { h.abort() })

	// Continuously drain stdout until EOF using bounded ReadSlice chunks so
	// abnormally long lines never cause unbounded allocations or stop draining.
	go func() {
		defer close(h.drainDoneCh)
		reader := bufio.NewReaderSize(stdout, ftcpIntMaxLineLen)
		var lineBuf strings.Builder
		lineTrunc := false
		readySent := false
		flushLine := func() {
			if lineBuf.Len() == 0 && !lineTrunc {
				return
			}
			line := strings.TrimRight(lineBuf.String(), "\r")
			if lineTrunc {
				h.stdoutBuf.WriteLine(line + "... (line truncated)")
			} else {
				h.stdoutBuf.WriteLine(line)
			}
			if !readySent && strings.HasPrefix(line, readyPrefix) {
				readySent = true
				h.readyCh <- line
			}
			lineBuf.Reset()
			lineTrunc = false
		}
		for {
			chunk, rerr := reader.ReadSlice('\n')
			if len(chunk) > 0 {
				if chunk[len(chunk)-1] == '\n' {
					chunk = chunk[:len(chunk)-1]
				}
				rem := ftcpIntMaxLineLen - lineBuf.Len()
				if rem > 0 {
					if len(chunk) > rem {
						lineBuf.Write(chunk[:rem])
						lineTrunc = true
					} else {
						lineBuf.Write(chunk)
					}
				} else {
					lineTrunc = true
				}
			}
			if rerr == bufio.ErrBufferFull {
				continue
			}
			flushLine()
			if rerr != nil {
				if !errors.Is(rerr, io.EOF) {
					h.stdoutBuf.WriteLine("stdout read error: " + rerr.Error())
				}
				break
			}
		}
		if !readySent {
			close(h.readyCh)
		}
	}()
	return h
}

func (h *helperProc) wait(timeout time.Duration) (error, bool) {
	h.waitOnce.Do(func() {
		go func() {
			<-h.drainDoneCh
			err := h.cmd.Wait()
			h.waitDone <- err
			close(h.waitDone)
		}()
	})
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case err := <-h.waitDone:
		return err, false
	case <-timer.C:
		_ = h.cmd.Process.Kill()
		killTimer := time.NewTimer(ftcpIntKillWaitTimeout)
		defer killTimer.Stop()
		select {
		case <-h.waitDone:
		case <-killTimer.C:
			return errors.New("timed out waiting for helper exit even after SIGKILL"), true
		}
		return errors.New("timed out waiting for helper exit"), true
	}
}

func (h *helperProc) abort() {
	if h.stopped {
		return
	}
	h.stopped = true
	_ = h.stdin.Close()
	_ = h.cmd.Process.Kill()
	_, _ = h.wait(ftcpIntKillWaitTimeout)
}

func (h *helperProc) parseStats(prefix string) (observerStats, bool) {
	for _, line := range strings.Split(h.stdoutBuf.String(), "\n") {
		if !strings.HasPrefix(line, prefix) {
			continue
		}
		var st observerStats
		for _, tok := range strings.Fields(strings.TrimPrefix(line, prefix)) {
			k, v, ok := strings.Cut(tok, "=")
			if !ok {
				continue
			}
			switch k {
			case "v4Total":
				st.v4Total, _ = strconv.ParseInt(v, 10, 64)
			case "v6Total":
				st.v6Total, _ = strconv.ParseInt(v, 10, 64)
			case "v4RST":
				st.v4RST, _ = strconv.ParseInt(v, 10, 64)
			case "v6RST":
				st.v6RST, _ = strconv.ParseInt(v, 10, 64)
			case "err":
				if v != "" {
					if decoded, err := url.QueryUnescape(v); err == nil {
						st.obsErr = decoded
					} else {
						st.obsErr = v
					}
				}
			case "reason":
				st.reason = v
			}
		}
		return st, true
	}
	return observerStats{}, false
}

func startFakeTCPServerHelper(t *testing.T, ns, backend, obfsMode string, disableFW, prodCleanup bool) *helperProc {
	t.Helper()
	disableStr := "0"
	if disableFW {
		disableStr = "1"
	}
	prodCleanupStr := "0"
	if prodCleanup {
		prodCleanupStr = "1"
	}
	h := startHelperProc(t, ns, []string{
		"HY_FTCP_HELPER=server",
		"HY_FTCP_OBFS=" + obfsMode,
		"HY_FTCP_PORT=" + ftcpIntPort,
		"HY_FTCP_SERVER_DISABLE_FW=" + disableStr,
		"HY_FTCP_SERVER_PROD_CLEANUP=" + prodCleanupStr,
		"HYSTERIA_FIREWALL_BACKEND=" + backend,
	}, ftcpIntReadyPfx)

	timer := time.NewTimer(ftcpIntServerReadyTTL)
	defer timer.Stop()
	select {
	case line, ok := <-h.readyCh:
		if !ok {
			h.abort()
			t.Fatalf("server helper exited before ready;\nstdout:\n%s\nstderr:\n%s", h.stdoutBuf.String(), h.stderrBuf.String())
		}
		fields := strings.Fields(strings.TrimPrefix(line, ftcpIntReadyPfx))
		if len(fields) != 2 {
			h.abort()
			t.Fatalf("unexpected ready line: %q", line)
		}
		h.tcpEchoAddr = fields[0]
		h.udpEchoAddr = fields[1]
		return h
	case <-timer.C:
		h.abort()
		t.Fatalf("timed out waiting for server helper ready;\nstdout:\n%s\nstderr:\n%s", h.stdoutBuf.String(), h.stderrBuf.String())
		return nil
	}
}

func (h *helperProc) stopServer(t *testing.T, useSIGINT bool) observerStats {
	t.Helper()
	require.False(t, h.stopped, "server helper already stopped")
	if useSIGINT {
		// Dedicated signal-shutdown path: keep stdin open and send SIGINT only.
		// Do not mark stopped until Signal succeeds so cleanup abort() still runs on failure.
		if err := h.cmd.Process.Signal(syscall.SIGINT); err != nil {
			h.abort()
			t.Fatalf("failed to send SIGINT to server helper: %v\nstdout:\n%s\nstderr:\n%s",
				err, h.stdoutBuf.String(), h.stderrBuf.String())
		}
		h.stopped = true
	} else {
		// Normal shutdown path: single trigger via stdin EOF.
		h.stopped = true
		_ = h.stdin.Close()
	}
	err, timedOut := h.wait(ftcpIntStopTimeout)
	if useSIGINT {
		_ = h.stdin.Close()
	}
	require.False(t, timedOut, "server helper timed out stopping;\nstdout:\n%s\nstderr:\n%s", h.stdoutBuf.String(), h.stderrBuf.String())
	require.NoError(t, err, "server helper failed to stop cleanly;\nstdout:\n%s\nstderr:\n%s", h.stdoutBuf.String(), h.stderrBuf.String())
	st, ok := h.parseStats(ftcpIntServerStatsPfx)
	require.True(t, ok, "server helper missing stats line;\nstdout:\n%s\nstderr:\n%s", h.stdoutBuf.String(), h.stderrBuf.String())
	return st
}

func startFakeTCPClientHelper(t *testing.T, ns, backend, obfsMode, serverAddr, tcpEchoAddr, udpEchoAddr string, disableFW bool) *helperProc {
	t.Helper()
	disableStr := "0"
	if disableFW {
		disableStr = "1"
	}
	return startHelperProc(t, ns, []string{
		"HY_FTCP_HELPER=client",
		"HY_FTCP_OBFS=" + obfsMode,
		"HY_FTCP_SERVER=" + serverAddr,
		"HY_FTCP_TCP_ECHO=" + tcpEchoAddr,
		"HY_FTCP_UDP_ECHO=" + udpEchoAddr,
		"HY_FTCP_DISABLE_FW=" + disableStr,
		"HYSTERIA_FIREWALL_BACKEND=" + backend,
	}, ftcpIntClientActive)
}

func (h *helperProc) waitActive(t *testing.T) {
	t.Helper()
	timer := time.NewTimer(ftcpIntClientTimeout)
	defer timer.Stop()
	select {
	case _, ok := <-h.readyCh:
		if !ok {
			h.abort()
			t.Fatalf("client helper exited before active;\nstdout:\n%s\nstderr:\n%s", h.stdoutBuf.String(), h.stderrBuf.String())
		}
	case <-timer.C:
		h.abort()
		t.Fatalf("timed out waiting for client helper active;\nstdout:\n%s\nstderr:\n%s", h.stdoutBuf.String(), h.stderrBuf.String())
	}
}

func (h *helperProc) finishClient(t *testing.T) observerStats {
	t.Helper()
	require.False(t, h.stopped, "client helper already stopped")
	h.stopped = true
	_ = h.stdin.Close()
	err, timedOut := h.wait(ftcpIntStopTimeout)
	require.False(t, timedOut, "client helper timed out stopping;\nstdout:\n%s\nstderr:\n%s", h.stdoutBuf.String(), h.stderrBuf.String())
	require.NoError(t, err, "client helper failed;\nstdout:\n%s\nstderr:\n%s", h.stdoutBuf.String(), h.stderrBuf.String())
	st, ok := h.parseStats(ftcpIntClientStatsPfx)
	require.True(t, ok, "client helper missing stats line;\nstdout:\n%s\nstderr:\n%s", h.stdoutBuf.String(), h.stderrBuf.String())
	return st
}

type rstObserver struct {
	fds     []int
	stopCh  chan struct{}
	wg      sync.WaitGroup
	v4Total atomic.Int64
	v6Total atomic.Int64
	v4RST   atomic.Int64
	v6RST   atomic.Int64
	errMu   sync.Mutex
	obsErr  error
	once    sync.Once
}

func startRSTObserver(isServer bool, port uint16) (*rstObserver, error) {
	o := &rstObserver{stopCh: make(chan struct{})}
	for _, spec := range []struct {
		domain int
		isIPv6 bool
	}{
		{domain: unix.AF_INET, isIPv6: false},
		{domain: unix.AF_INET6, isIPv6: true},
	} {
		fd, err := unix.Socket(spec.domain, unix.SOCK_RAW|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, unix.IPPROTO_TCP)
		if err != nil {
			o.Close()
			return nil, err
		}
		o.fds = append(o.fds, fd)
		o.wg.Add(1)
		go o.loop(fd, spec.isIPv6, isServer, port)
	}
	return o, nil
}

func (o *rstObserver) recordErr(err error) {
	if err == nil {
		return
	}
	o.errMu.Lock()
	if o.obsErr == nil {
		o.obsErr = err
	}
	o.errMu.Unlock()
}

func (o *rstObserver) drainOnce(fd int, buf []byte, isIPv6, isServer bool, port uint16) bool {
	for {
		rn, _, rerr := unix.Recvfrom(fd, buf, unix.MSG_DONTWAIT)
		if rerr == unix.EINTR {
			continue
		}
		if rerr == unix.EAGAIN || rerr == unix.EWOULDBLOCK {
			return true
		}
		if rerr != nil {
			o.recordErr(fmt.Errorf("rstObserver recvfrom (ipv6=%v): %w", isIPv6, rerr))
			return false
		}
		if rn <= 0 {
			continue
		}
		tcpSeg := buf[:rn]
		if !isIPv6 {
			if rn < 20 || buf[0]>>4 != 4 {
				continue
			}
			ihl := int(buf[0]&0x0f) * 4
			if ihl < 20 || rn < ihl+20 {
				continue
			}
			tcpSeg = buf[ihl:rn]
		} else if rn < 20 {
			continue
		}
		srcPort := binary.BigEndian.Uint16(tcpSeg[0:2])
		dstPort := binary.BigEndian.Uint16(tcpSeg[2:4])
		if isServer && dstPort != port {
			continue
		}
		if !isServer && srcPort != port {
			continue
		}
		if isIPv6 {
			o.v6Total.Add(1)
		} else {
			o.v4Total.Add(1)
		}
		if tcpSeg[13]&0x04 != 0 {
			if isIPv6 {
				o.v6RST.Add(1)
			} else {
				o.v4RST.Add(1)
			}
		}
	}
}

func (o *rstObserver) loop(fd int, isIPv6, isServer bool, port uint16) {
	defer o.wg.Done()
	buf := make([]byte, 2048)
	pfd := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	for {
		select {
		case <-o.stopCh:
			// Final drain ensures packets already queued before shutdown are counted.
			o.drainOnce(fd, buf, isIPv6, isServer, port)
			return
		default:
		}
		n, err := unix.Poll(pfd, 50)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			o.recordErr(fmt.Errorf("rstObserver poll (ipv6=%v): %w", isIPv6, err))
			return
		}
		if n <= 0 {
			continue
		}
		if !o.drainOnce(fd, buf, isIPv6, isServer, port) {
			return
		}
	}
}

func (o *rstObserver) Stats() (v4Total, v6Total, v4RST, v6RST int64, err error) {
	o.errMu.Lock()
	err = o.obsErr
	o.errMu.Unlock()
	return o.v4Total.Load(), o.v6Total.Load(), o.v4RST.Load(), o.v6RST.Load(), err
}

func (o *rstObserver) Close() {
	o.once.Do(func() {
		close(o.stopCh)
		o.wg.Wait()
		for _, fd := range o.fds {
			_ = unix.Close(fd)
		}
	})
}

func setupFakeTCPTestNamespaces(t *testing.T, caseID int) (serverNS, clientNS string) {
	t.Helper()
	prefix := fmt.Sprintf("hy-ftcp-%d-%d-", os.Getpid(), caseID)
	serverNS, clientNS = prefix+"s", prefix+"c"
	for _, ns := range []string{serverNS, clientNS} {
		ftcpExecCmd(t, "ip", "netns", "add", ns)
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), ftcpIntExecTimeout)
			defer cancel()
			out, err := exec.CommandContext(ctx, "ip", "netns", "del", ns).CombinedOutput()
			require.NoError(t, err, "failed to delete netns %s: %s", ns, out)
		})
		ftcpExecCmd(t, "ip", "-n", ns, "link", "set", "lo", "up")
	}

	ftcpExecCmd(t, "ip", "-n", serverNS, "link", "add", "s0", "type", "veth", "peer", "name", "c0", "netns", clientNS)
	for _, end := range []struct{ ns, iface, v4, v6 string }{
		{serverNS, "s0", "192.0.2.1/24", "fd00:10::1/64"},
		{clientNS, "c0", "192.0.2.2/24", "fd00:10::2/64"},
	} {
		ftcpExecCmd(t, "ip", "-n", end.ns, "link", "set", "dev", end.iface, "mtu", "1280")
		ftcpExecCmd(t, "ip", "-n", end.ns, "addr", "add", end.v4, "dev", end.iface)
		ftcpExecCmd(t, "ip", "-n", end.ns, "-6", "addr", "add", end.v6, "dev", end.iface, "nodad")
		ftcpExecCmd(t, "ip", "-n", end.ns, "link", "set", end.iface, "up")
	}
	return serverNS, clientNS
}

type nftRulesetJSON struct {
	NFTables []struct {
		Table *struct {
			Family string `json:"family"`
			Name   string `json:"name"`
		} `json:"table"`
		Chain *struct {
			Family string `json:"family"`
			Table  string `json:"table"`
			Name   string `json:"name"`
			Hook   string `json:"hook"`
		} `json:"chain"`
		Rule *struct {
			Family string            `json:"family"`
			Table  string            `json:"table"`
			Chain  string            `json:"chain"`
			Expr   []json.RawMessage `json:"expr"`
		} `json:"rule"`
	} `json:"nftables"`
}

func nftIsPayload(raw json.RawMessage, protocol, field string) bool {
	var obj struct {
		Payload *struct {
			Protocol string `json:"protocol"`
			Field    string `json:"field"`
		} `json:"payload"`
	}
	if err := json.Unmarshal(raw, &obj); err != nil || obj.Payload == nil {
		return false
	}
	return obj.Payload.Protocol == protocol && obj.Payload.Field == field
}

func nftDecodeInt(raw json.RawMessage) (int, bool) {
	var n int
	if err := json.Unmarshal(raw, &n); err != nil {
		return 0, false
	}
	return n, true
}

func nftIsRSTFlagValue(raw json.RawMessage) bool {
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s == "rst"
	}
	if n, ok := nftDecodeInt(raw); ok {
		return n == 4
	}
	return false
}

func nftIsTCPFlagsRSTMatch(op string, left, right json.RawMessage) bool {
	var bitAnd struct {
		And []json.RawMessage `json:"&"`
	}
	if err := json.Unmarshal(left, &bitAnd); err != nil || len(bitAnd.And) != 2 {
		return false
	}
	hasFlags := (nftIsPayload(bitAnd.And[0], "tcp", "flags") && nftIsRSTFlagValue(bitAnd.And[1])) ||
		(nftIsPayload(bitAnd.And[1], "tcp", "flags") && nftIsRSTFlagValue(bitAnd.And[0]))
	if !hasFlags {
		return false
	}
	switch op {
	case "!=":
		n, ok := nftDecodeInt(right)
		return ok && n == 0
	case "==":
		return nftIsRSTFlagValue(right)
	default:
		return false
	}
}

func nftRulesetHasRule(jsonRuleset, family, portField string, port int, wantDAddr string) (bool, error) {
	var doc nftRulesetJSON
	if err := json.Unmarshal([]byte(jsonRuleset), &doc); err != nil {
		return false, err
	}

	type tableKey struct{ family, name string }
	type chainKey struct{ family, table, name string }
	tables := make(map[tableKey]bool)
	chains := make(map[chainKey]bool)

	for _, item := range doc.NFTables {
		if item.Table != nil && item.Table.Family == family && strings.HasPrefix(item.Table.Name, "hysteria_ftcp_") {
			tables[tableKey{family: item.Table.Family, name: item.Table.Name}] = true
		}
	}
	for _, item := range doc.NFTables {
		if item.Chain != nil && item.Chain.Hook == "output" && tables[tableKey{family: item.Chain.Family, name: item.Chain.Table}] {
			chains[chainKey{family: item.Chain.Family, table: item.Chain.Table, name: item.Chain.Name}] = true
		}
	}
	var wantIP net.IP
	if wantDAddr != "" {
		wantIP = net.ParseIP(wantDAddr)
	}
	for _, item := range doc.NFTables {
		if item.Rule == nil || !chains[chainKey{family: item.Rule.Family, table: item.Rule.Table, name: item.Rule.Chain}] {
			continue
		}
		var hasPort, hasRST, hasDrop bool
		hasDAddr := wantDAddr == ""
		for _, rawExpr := range item.Rule.Expr {
			var exprObj map[string]json.RawMessage
			if err := json.Unmarshal(rawExpr, &exprObj); err != nil {
				continue
			}
			if _, ok := exprObj["drop"]; ok {
				hasDrop = true
				continue
			}
			rawMatch, ok := exprObj["match"]
			if !ok {
				continue
			}
			var matchObj struct {
				Op    string          `json:"op"`
				Left  json.RawMessage `json:"left"`
				Right json.RawMessage `json:"right"`
			}
			if err := json.Unmarshal(rawMatch, &matchObj); err != nil {
				continue
			}
			if matchObj.Op == "==" && nftIsPayload(matchObj.Left, "tcp", portField) {
				if v, ok := nftDecodeInt(matchObj.Right); ok && v == port {
					hasPort = true
				}
			}
			if wantDAddr != "" && matchObj.Op == "==" && nftIsPayload(matchObj.Left, family, "daddr") {
				var s string
				if err := json.Unmarshal(matchObj.Right, &s); err == nil {
					gotIP := net.ParseIP(s)
					if wantIP != nil && gotIP != nil && wantIP.Equal(gotIP) {
						hasDAddr = true
					}
				}
			}
			if nftIsTCPFlagsRSTMatch(matchObj.Op, matchObj.Left, matchObj.Right) {
				hasRST = true
			}
		}
		if hasPort && hasDAddr && hasRST && hasDrop {
			return true, nil
		}
	}
	return false, nil
}

func assertNFTRulePresent(t *testing.T, jsonRuleset, family, portField string, port int, wantDAddr string) {
	t.Helper()
	matched, err := nftRulesetHasRule(jsonRuleset, family, portField, port, wantDAddr)
	require.NoError(t, err, "invalid nft -j list ruleset output:\n%s", jsonRuleset)
	require.True(t, matched, "did not find %s output hysteria_ftcp_ rule matching %s=%d daddr=%q rst drop in:\n%s",
		family, portField, port, wantDAddr, jsonRuleset)
}

func TestNFTRuleMatcherFixtures(t *testing.T) {
	cases := []struct {
		name      string
		ruleset   string
		family    string
		portField string
		port      int
		wantDAddr string
		want      bool
	}{
		{
			name:      "compact server rule matches",
			ruleset:   `{"nftables":[{"table":{"family":"ip","name":"hysteria_ftcp_abc"}},{"chain":{"family":"ip","table":"hysteria_ftcp_abc","name":"output","hook":"output"}},{"rule":{"family":"ip","table":"hysteria_ftcp_abc","chain":"output","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"sport"}},"right":4433}},{"match":{"op":"!=","left":{"&":[{"payload":{"protocol":"tcp","field":"flags"}},"rst"]},"right":0}},{"drop":null}]}}]}`,
			family:    "ip",
			portField: "sport",
			port:      4433,
			want:      true,
		},
		{
			name: "pretty printed client ipv6 rule matches",
			ruleset: `{
				"nftables": [
					{ "table": { "family": "ip6", "name": "hysteria_ftcp_xyz" } },
					{ "chain": { "family": "ip6", "table": "hysteria_ftcp_xyz", "name": "output", "hook": "output" } },
					{ "rule": {
						"family": "ip6",
						"table": "hysteria_ftcp_xyz",
						"chain": "output",
						"expr": [
							{ "match": { "op": "==", "left": { "payload": { "protocol": "ip6", "field": "daddr" } }, "right": "fd00:10::1" } },
							{ "match": { "op": "==", "left": { "payload": { "protocol": "tcp", "field": "dport" } }, "right": 4433 } },
							{ "match": { "op": "!=", "left": { "&": [ { "payload": { "protocol": "tcp", "field": "flags" } }, "rst" ] }, "right": 0 } },
							{ "drop": null }
						]
					} }
				]
			}`,
			family:    "ip6",
			portField: "dport",
			port:      4433,
			wantDAddr: "fd00:10::1",
			want:      true,
		},
		{
			name:      "flags & rst == rst form matches",
			ruleset:   `{"nftables":[{"table":{"family":"ip","name":"hysteria_ftcp_alt"}},{"chain":{"family":"ip","table":"hysteria_ftcp_alt","name":"output","hook":"output"}},{"rule":{"family":"ip","table":"hysteria_ftcp_alt","chain":"output","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"sport"}},"right":4433}},{"match":{"op":"==","left":{"&":[4,{"payload":{"protocol":"tcp","field":"flags"}}]},"right":4}},{"drop":null}]}}]}`,
			family:    "ip",
			portField: "sport",
			port:      4433,
			want:      true,
		},
		{
			name:      "reversed sport operator rejected",
			ruleset:   `{"nftables":[{"table":{"family":"ip","name":"hysteria_ftcp_bad1"}},{"chain":{"family":"ip","table":"hysteria_ftcp_bad1","name":"output","hook":"output"}},{"rule":{"family":"ip","table":"hysteria_ftcp_bad1","chain":"output","expr":[{"match":{"op":"!=","left":{"payload":{"protocol":"tcp","field":"sport"}},"right":4433}},{"match":{"op":"!=","left":{"&":[{"payload":{"protocol":"tcp","field":"flags"}},"rst"]},"right":0}},{"drop":null}]}}]}`,
			family:    "ip",
			portField: "sport",
			port:      4433,
			want:      false,
		},
		{
			name:      "reversed flags & rst == 0 rejected",
			ruleset:   `{"nftables":[{"table":{"family":"ip","name":"hysteria_ftcp_bad2"}},{"chain":{"family":"ip","table":"hysteria_ftcp_bad2","name":"output","hook":"output"}},{"rule":{"family":"ip","table":"hysteria_ftcp_bad2","chain":"output","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"sport"}},"right":4433}},{"match":{"op":"==","left":{"&":[{"payload":{"protocol":"tcp","field":"flags"}},"rst"]},"right":0}},{"drop":null}]}}]}`,
			family:    "ip",
			portField: "sport",
			port:      4433,
			want:      false,
		},
		{
			name:      "reversed flags & rst != rst rejected",
			ruleset:   `{"nftables":[{"table":{"family":"ip","name":"hysteria_ftcp_bad3"}},{"chain":{"family":"ip","table":"hysteria_ftcp_bad3","name":"output","hook":"output"}},{"rule":{"family":"ip","table":"hysteria_ftcp_bad3","chain":"output","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"sport"}},"right":4433}},{"match":{"op":"!=","left":{"&":[{"payload":{"protocol":"tcp","field":"flags"}},"rst"]},"right":"rst"}},{"drop":null}]}}]}`,
			family:    "ip",
			portField: "sport",
			port:      4433,
			want:      false,
		},
		{
			name:      "reversed daddr operator rejected",
			ruleset:   `{"nftables":[{"table":{"family":"ip","name":"hysteria_ftcp_bad4"}},{"chain":{"family":"ip","table":"hysteria_ftcp_bad4","name":"output","hook":"output"}},{"rule":{"family":"ip","table":"hysteria_ftcp_bad4","chain":"output","expr":[{"match":{"op":"!=","left":{"payload":{"protocol":"ip","field":"daddr"}},"right":"192.0.2.1"}},{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":4433}},{"match":{"op":"!=","left":{"&":[{"payload":{"protocol":"tcp","field":"flags"}},"rst"]},"right":0}},{"drop":null}]}}]}`,
			family:    "ip",
			portField: "dport",
			port:      4433,
			wantDAddr: "192.0.2.1",
			want:      false,
		},
		{
			name:      "cross-rule split rejected",
			ruleset:   `{"nftables":[{"table":{"family":"ip","name":"hysteria_ftcp_split"}},{"chain":{"family":"ip","table":"hysteria_ftcp_split","name":"output","hook":"output"}},{"rule":{"family":"ip","table":"hysteria_ftcp_split","chain":"output","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"sport"}},"right":4433}}]}},{"rule":{"family":"ip","table":"hysteria_ftcp_split","chain":"output","expr":[{"match":{"op":"!=","left":{"&":[{"payload":{"protocol":"tcp","field":"flags"}},"rst"]},"right":0}},{"drop":null}]}}]}`,
			family:    "ip",
			portField: "sport",
			port:      4433,
			want:      false,
		},
		{
			name:      "wrong hook rejected",
			ruleset:   `{"nftables":[{"table":{"family":"ip","name":"hysteria_ftcp_hook"}},{"chain":{"family":"ip","table":"hysteria_ftcp_hook","name":"output","hook":"input"}},{"rule":{"family":"ip","table":"hysteria_ftcp_hook","chain":"output","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"sport"}},"right":4433}},{"match":{"op":"!=","left":{"&":[{"payload":{"protocol":"tcp","field":"flags"}},"rst"]},"right":0}},{"drop":null}]}}]}`,
			family:    "ip",
			portField: "sport",
			port:      4433,
			want:      false,
		},
		{
			name:      "wrong table prefix rejected",
			ruleset:   `{"nftables":[{"table":{"family":"ip","name":"other_table"}},{"chain":{"family":"ip","table":"other_table","name":"output","hook":"output"}},{"rule":{"family":"ip","table":"other_table","chain":"output","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"sport"}},"right":4433}},{"match":{"op":"!=","left":{"&":[{"payload":{"protocol":"tcp","field":"flags"}},"rst"]},"right":0}},{"drop":null}]}}]}`,
			family:    "ip",
			portField: "sport",
			port:      4433,
			want:      false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := nftRulesetHasRule(tc.ruleset, tc.family, tc.portField, tc.port, tc.wantDAddr)
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
}

func hasFlagPair(fields []string, flag, val string) bool {
	for i := 0; i+1 < len(fields); i++ {
		if fields[i] == flag && fields[i+1] == val {
			return true
		}
	}
	return false
}

func hasFlagTriple(fields []string, flag, v1, v2 string) bool {
	for i := 0; i+2 < len(fields); i++ {
		if fields[i] == flag && fields[i+1] == v1 && fields[i+2] == v2 {
			return true
		}
	}
	return false
}

func hasIPFlag(fields []string, flag, wantIP string) bool {
	want := net.ParseIP(wantIP)
	for i := 0; i+1 < len(fields); i++ {
		if fields[i] != flag {
			continue
		}
		raw := fields[i+1]
		if raw == wantIP || raw == wantIP+"/32" || raw == wantIP+"/128" {
			return true
		}
		if ipStr, mask, ok := strings.Cut(raw, "/"); ok {
			if (mask == "32" || mask == "128") && want != nil && want.Equal(net.ParseIP(ipStr)) {
				return true
			}
		} else if want != nil && want.Equal(net.ParseIP(raw)) {
			return true
		}
	}
	return false
}

func assertIPTablesRulePresent(t *testing.T, saveOut, portFlag, port, wantDAddr string) {
	t.Helper()
	currentTable := ""
	for _, line := range strings.Split(saveOut, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "*") {
			currentTable = trimmed
			continue
		}
		if (currentTable != "*raw" && currentTable != "*filter") || !strings.HasPrefix(trimmed, "-A OUTPUT ") {
			continue
		}
		fields := strings.Fields(trimmed)
		if !hasFlagPair(fields, "-p", "tcp") ||
			!hasFlagPair(fields, portFlag, port) ||
			!hasFlagTriple(fields, "--tcp-flags", "RST", "RST") ||
			!hasFlagPair(fields, "-j", "DROP") {
			continue
		}
		if wantDAddr != "" && !hasIPFlag(fields, "-d", wantDAddr) {
			continue
		}
		return
	}
	t.Fatalf("did not find exact OUTPUT anti-RST rule (%s=%s daddr=%q) in iptables-save output:\n%s",
		portFlag, port, wantDAddr, saveOut)
}

func assertServerFirewallPresent(t *testing.T, ns, backend, port string) {
	t.Helper()
	portNum, err := strconv.Atoi(port)
	require.NoError(t, err)
	if backend == "nftables" {
		out := ftcpExecCmd(t, "ip", "netns", "exec", ns, "nft", "-j", "list", "ruleset")
		assertNFTRulePresent(t, out, "ip", "sport", portNum, "")
		assertNFTRulePresent(t, out, "ip6", "sport", portNum, "")
		return
	}
	out4 := ftcpExecCmd(t, "ip", "netns", "exec", ns, "iptables-save")
	assertIPTablesRulePresent(t, out4, "--sport", port, "")
	out6 := ftcpExecCmd(t, "ip", "netns", "exec", ns, "ip6tables-save")
	assertIPTablesRulePresent(t, out6, "--sport", port, "")
}

func assertClientFirewallPresent(t *testing.T, ns, backend, serverIP, port string, isIPv6 bool) {
	t.Helper()
	portNum, err := strconv.Atoi(port)
	require.NoError(t, err)
	if backend == "nftables" {
		out := ftcpExecCmd(t, "ip", "netns", "exec", ns, "nft", "-j", "list", "ruleset")
		family := "ip"
		if isIPv6 {
			family = "ip6"
		}
		assertNFTRulePresent(t, out, family, "dport", portNum, serverIP)
		return
	}
	bin := "iptables-save"
	if isIPv6 {
		bin = "ip6tables-save"
	}
	out := ftcpExecCmd(t, "ip", "netns", "exec", ns, bin)
	assertIPTablesRulePresent(t, out, "--dport", port, serverIP)
}

func assertIPTablesNoPortRule(t *testing.T, saveOut, portFlag, port string) {
	t.Helper()
	currentTable := ""
	for _, line := range strings.Split(saveOut, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "*") {
			currentTable = trimmed
			continue
		}
		if (currentTable != "*raw" && currentTable != "*filter") || !strings.HasPrefix(trimmed, "-A OUTPUT ") {
			continue
		}
		fields := strings.Fields(trimmed)
		if hasFlagPair(fields, portFlag, port) {
			t.Fatalf("expected anti-RST rule %s=%s to be removed, still found line %q in:\n%s",
				portFlag, port, trimmed, saveOut)
		}
	}
}

func assertFirewallCleaned(t *testing.T, ns, backend, portFlag, port string) {
	t.Helper()
	if backend == "nftables" {
		out := ftcpExecCmd(t, "ip", "netns", "exec", ns, "nft", "list", "ruleset")
		require.NotContains(t, strings.ToLower(out), "hysteria", "cleanup must remove all nftables rules")
		return
	}
	out4 := ftcpExecCmd(t, "ip", "netns", "exec", ns, "iptables-save")
	assertIPTablesNoPortRule(t, out4, portFlag, port)
	out6 := ftcpExecCmd(t, "ip", "netns", "exec", ns, "ip6tables-save")
	assertIPTablesNoPortRule(t, out6, portFlag, port)
}

func ftcpExecCmd(t *testing.T, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), ftcpIntExecTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, args[0], args[1:]...).CombinedOutput()
	require.NoError(t, err, "%v: %s", args, out)
	return string(out)
}

func generateFakeTCPIntegrationCert(t *testing.T) tls.Certificate {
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

func serveTCPEcho(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			_, _ = io.Copy(c, c)
		}(conn)
	}
}

func serveUDPEcho(conn *net.UDPConn) {
	buf := make([]byte, 2048)
	for {
		n, addr, err := conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		_, _ = conn.WriteToUDP(buf[:n], addr)
	}
}

func makeTestPattern(size int) []byte {
	b := make([]byte, size)
	for i := range b {
		b[i] = byte(i*31 + 17)
	}
	return b
}
