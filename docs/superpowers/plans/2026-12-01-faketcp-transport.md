# Linux Native FakeTCP Transport Implementation Plan

> **Design Spec**: [docs/superpowers/specs/2026-12-01-faketcp-transport-design.md](../specs/2026-12-01-faketcp-transport-design.md)

**Goal:** Implement a pure-Go, zero-new-dependency Linux native FakeTCP transport (`extras/transport/faketcp`) integrated with Hysteria 2 client/server (`app/cmd`), `app/internal/sockopts`, and `app/internal/firewall` (`nftables` `priority -300` / `iptables` `raw`→`filter` fallback), fully compatible with old Linux kernels (3.2+) and OpenWrt routers, without modifying `core`.

**Architecture:** `extras/transport/faketcp` implements `net.PacketConn` beneath `obfs` and `quic-go` using a testable `packetWire` abstraction. Production Linux uses `SOCK_RAW` (`IPPROTO_TCP`) + dummy TCP port reservation + cBPF filtering + `IPV6_CHECKSUM=16` / `IP_PKTINFO`; unit and full QUIC end-to-end tests use an in-memory `memWire` requiring no root privileges.

---

### Task 1: Pure-Go TCP Header, Options & Checksum Codec (`extras/transport/faketcp/tcp.go`)

**Files:**
- Modify: `extras/go.mod` (promote `golang.org/x/sys` to direct requirement)
- Create: `extras/transport/faketcp/tcp.go`
- Create: `extras/transport/faketcp/tcp_test.go`

**Scope:**
- Constants & flags (`flagFIN`, `flagSYN`, `flagRST`, `flagPSH`, `flagACK`, `tcpHeaderMinLen=20`, `synHeaderLen=40`, `dataHeaderLen=32`, `defaultWindow=64240`, `packetBufSize=4096`).
- `tcpSegment` struct (`SrcPort`, `DstPort`, `Seq`, `Ack`, `Flags`, `Window`, `TSval`, `TSecr`, `HasTS`, `Payload`).
- `encodeSegment(dst []byte, seg tcpSegment, srcIP, dstIP netip.Addr, isIPv6, checksumOffload bool) ([]byte, error)`:
  - Writes 40B header for `SYN` / `SYN|ACK` (`MSS`, `SACK Permitted`, `Timestamps`, `NOP`, `Window Scale=7`) or 32B header for `ACK` / `PSH|ACK` / `FIN|ACK` (`NOP`, `NOP`, `Timestamps`).
  - Zeroes checksum bytes `16..17` when `checksumOffload == true`; otherwise computes full IPv4 or IPv6 pseudo-header TCP checksum.
- `decodeSegment(raw []byte, srcIP, dstIP netip.Addr, checksumOffload bool) (tcpSegment, error)`:
  - Validates length (`>= 20`), `dataOffset` (`>= 20 && <= len(raw)`), verifies checksum when `!checksumOffload`, parses `Timestamps` option if present, slices payload.
- `tcpChecksum(srcIP, dstIP netip.Addr, segment []byte) uint16` supporting both unmapped IPv4 and IPv6 pseudo-headers.
- Unit tests in `tcp_test.go`: round-trip for all 5 packet types (IPv4 & IPv6, offload on/off), golden checksum check, truncated/bad-offset/bad-checksum rejection.

**Verification:** `go test -v ./extras/transport/faketcp -run TestTCP`

---

### Task 2: `packetWire` Abstraction, State Machine & `net.PacketConn` (`wire.go`, `session.go`, `conn.go`)

**Files:**
- Create: `extras/transport/faketcp/wire.go`
- Create: `extras/transport/faketcp/session.go`
- Create: `extras/transport/faketcp/conn.go`
- Create: `extras/transport/faketcp/conn_test.go`

**Scope:**
- `Options`, `BoundFamilies`, `rawPacket`, `packetWire` definitions, `normalizeAddr(net.IP) netip.Addr` (always `.Unmap()`).
- Session state (`synSent`, `synReceived`, `established`), monotonic `TSval` helper, modulo-$2^{32}$ sequence comparison `seqAfter(a, b uint32) bool`.
- Client handshake (`dialWithWire`): `SYN` exponential backoff (`500ms -> 1s -> 2s`, capped by `HandshakeTimeout` default `5s`), `SYN+ACK` validation (`Ack == ISN + 1`), `ACK` reply, transition to background reader. Established handling: duplicate `SYN+ACK` re-sends `ACK`, ignore spoofed `RST`.
- Server session table (`listenWithWires`):
  - Idempotent duplicate `SYN` (`synReceived` && `seg.Seq == peerISN` → re-send `SYN+ACK` with same `serverISN`; `established` && `seg.Seq == peerISN` → ignore).
  - New `SYN` (`seg.Seq != peerISN`) → create/reset session; half-open cap (`maxHalfOpenSessions = 4096`) and `15s` half-open timeout; `IdleTimeout` (default `120s`) GC every `15s`.
  - `ACK` or `PSH|ACK` (with payload) promotes `synReceived` → `established` when `seg.Ack == localSeq`.
  - Validated `FIN|ACK` (`seg.Ack == localSeq` or within recent window) removes session; unauthenticated `RST` ignored.
- `fakeTCPConn` implementing `net.PacketConn` + `SetReadBuffer` / `SetWriteBuffer` / `BoundFamilies` (explicitly **not** implementing `SyscallConn` or `ReadMsgUDP`):
  - Bounded `recvQueue` (`1024`) with non-blocking drop-on-full returning buffers to `4096B` `sync.Pool`.
  - Queue-level `SetReadDeadline` / `SetDeadline` via timer + wakeup channel.
  - `WriteTo` returns `(len(p), nil)` when silently dropping expired server sessions.
  - Idempotent `Close()` (client sends `FIN|ACK`, closes wires, unblocks `ReadFrom`, waits on `sync.WaitGroup`).
- Comprehensive rootless tests using `memWire` (with configurable loss, delay, reordering, offload flag) covering all state machine paths and goroutine cleanup (`runtime.NumGoroutine()` check).

**Verification:** `go test -race -v ./extras/transport/faketcp`

---

### Task 3: Linux Raw Socket, Dummy Port Reservation & cBPF Filter (`raw_linux.go`, `raw_other.go`)

**Files:**
- Create: `extras/transport/faketcp/raw_linux.go`
- Create: `extras/transport/faketcp/raw_other.go`
- Create: `extras/transport/faketcp/raw_linux_test.go`

**Scope:**
- Public `Dial(remoteAddr *net.UDPAddr, opts Options) (net.PacketConn, error)` and `Listen(listenAddr *net.UDPAddr, opts Options) (net.PacketConn, error)`.
- Non-Linux stub in `raw_other.go` returning `ErrUnsupported` (`"faketcp transport is only supported on Linux"`).
- Linux dummy TCP socket port reservation (`SOCK_STREAM | SOCK_CLOEXEC`, `bind` only, no `listen`/`connect`; dual-stack `:0` binds IPv4 first to get port `P` then IPv6 `[::]:P` with `IPV6_V6ONLY=1`; graceful IPv4-only degradation on `EAFNOSUPPORT` for wildcard listens).
- Raw socket (`SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC`, `IPPROTO_TCP`) wrapped via `os.NewFile` + `SyscallConn()` for Go epoll `netpoll` integration.
- `Options.Control(fd)` invoked on raw socket(s) and on client UDP route-probe socket **before** `unix.Connect` + `unix.Getsockname`.
- IPv4 RX: validate `ihl >= 20`, `totLen := binary.BigEndian.Uint16(buf[2:4])`, `totLen >= ihl+20 && totLen <= n`, slice `buf[ihl:totLen]`, extract `srcIP`/`dstIP`, optional `bindIP` user-space check.
- IPv4 TX: `SockaddrInet4{Port: 0}`, server multi-homed `IP_PKTINFO` via `unix.Sendmsg` (`unix.PktInfo4`) when `localIP.IsValid()`.
- IPv6 RX/TX: `IPV6_CHECKSUM=16`, `ChecksumOffload() == true`, `SockaddrInet6{Port: 0}`, kernel `__raw_v6_lookup` handles `unix.Bind` destination filtering.
- Classic BPF (`SO_ATTACH_FILTER`) builders (`buildIPv4BPF`, `buildIPv6BPF`) with IPv4 non-initial fragment drop (`ldh [6]`, `jset #0x1fff`) and `0xffffffff` accept, plus graceful fallback when `SO_ATTACH_FILTER` fails.
- Clear permission error wrapping for `EPERM` / `EACCES`.
- Unit tests in `raw_linux_test.go`: cBPF bytecode instruction/offset verification (IPv4 & IPv6, client & server), IPv4 packet parsing/truncation edge cases.

**Verification:** `go test -race -v ./extras/transport/faketcp`

---

### Task 4: Rootless End-to-End QUIC + Obfs Integration Test (`extras/transport/faketcp/integration_test.go`)

**Files:**
- Create: `extras/transport/faketcp/integration_test.go`

**Scope:**
- Connect `core/client` ↔ `core/server` directly over `faketcp` (`dialWithWire` / `listenWithWires` backed by `memWire`) with self-signed TLS cert.
- Test both plain FakeTCP and FakeTCP wrapped with `obfs.NewSalamanderObfuscator` (verifying `QUIC ↔ obfs ↔ faketcp` stack).
- Verify Hysteria 2 HTTP/3 auth handshake, TCP echo proxy, and UDP datagram echo proxy end-to-end without root privileges.

**Verification:** `go test -race -v ./extras/transport/faketcp -run TestIntegration`

---

### Task 5: `sockopts.FDControlFunc()` & `firewall.SetupFakeTCPBlockRST()`

**Files:**
- Modify: `app/internal/sockopts/sockopts.go`
- Modify: `app/internal/sockopts/sockopts_linux.go`
- Modify: `app/internal/firewall/firewall.go`
- Modify: `app/internal/firewall/firewall_linux.go`
- Modify: `app/internal/firewall/firewall_others.go`
- Modify: `app/internal/firewall/firewall_linux_test.go`

**Scope:**
- `sockopts`: export `FDControlFunc() func(fd int) error` applying `BindInterface` (`SO_BINDTODEVICE`) and `FirewallMark` (`SO_MARK`) directly to raw socket fds (Linux implemented, non-Linux returns nil/unsupported via `CheckSupported`).
- `firewall`:
  - `FakeTCPRSTRule{IsServer bool, IPs []net.IP, Port uint16, EnableIPv4 bool, EnableIPv6 bool}` and `SetupFakeTCPBlockRST(rule FakeTCPRSTRule) (io.Closer, error)`.
  - `nftables`: per-instance unique table name `hysteria_ftcp_<hash>_<rand>`, `chain output { type filter hook output priority -300; policy accept; }`, server `sport` / client multi-IP `daddr + dport` RST drop rules, atomic `delete table` on `Close()`.
  - `iptables`/`ip6tables`: try `-t raw -I OUTPUT 1 ...` first; on failure automatically fall back to `-t filter -I OUTPUT 1 ...`; `Close()` deletes from whichever table succeeded.
  - Partial failure rollback on fatal errors; client dual-stack graceful IPv6 degradation (warn & skip IPv6 if IPv4 succeeded and IPv6/ip6tables fails on IPv4-only OpenWrt).
- Comprehensive mock `commandRunner` tests in `firewall_linux_test.go`.

**Verification:** `go test -race -v ./app/internal/sockopts ./app/internal/firewall`

---

### Task 6: Client CLI Integration (`client.go`, `ping.go`, `speedtest.go` + Tests)

**Files:**
- Modify: `app/cmd/client.go`
- Modify: `app/cmd/ping.go`
- Modify: `app/cmd/speedtest.go`
- Modify: `app/cmd/client_test.yaml`
- Modify: `app/cmd/client_test.go`

**Scope:**
- Add `clientConfigTransportFakeTCP{HandshakeTimeout time.Duration, DisableFirewall bool}` to `clientConfigTransport`.
- Add `validateFakeTCP()` (called after `parseURI()` and before `startFakeTCPFirewall()` & `parseRealmAddr()`): rejects `mimic`, port hopping, `realm://`, `fdControlUnixSocket`, invalid `handshakeTimeout` (`< 1s` or `> 60s`).
- Wire `case "faketcp":` in `fillConnFactory` using `faketcp.Dial` with `so.FDControlFunc()`, and force `DisableGSO = true` + `DisablePathMTUDiscovery = true` in `fillQUICConfig`.
- Implement `startFakeTCPFirewall()` resolving all A/AAAA records (like `mimicServerAddrs()`), calling `firewall.SetupFakeTCPBlockRST`.
- Refactor `runClient`, `runPing`, `runSpeedtest` (including `runSingleTest` error propagation) into error-returning helpers so `defer fwCleanup.Close()` always runs before `logger.Fatal`.
- Update `client_test.yaml` (`disableFirewall: true` for `assertAllFieldsSet`) and add unit tests in `client_test.go` for config parsing, GSO/PMTUD flags, and all conflict errors.

**Verification:** `go test -race -v ./app/cmd -run TestClient`

---

### Task 7: Server CLI Integration (`server.go` + Tests) & Full Verification

**Files:**
- Modify: `app/cmd/server.go`
- Modify: `app/cmd/server_test.yaml`
- Modify: `app/cmd/server_test.go`

**Scope:**
- Add `serverConfigTransport` + `serverConfigTransportFakeTCP{IdleTimeout time.Duration, DisableFirewall bool}` to `serverConfig`.
- Add `validateFakeTCP()` running before `fillConn()` and `parseServerRealmAddr()`: rejects `mimic`, port ranges, `realm`, invalid `idleTimeout` (`< 10s` or `> 3600s`), and TCP port conflicts with `masquerade.listenHTTP`, `masquerade.listenHTTPS`, `trafficStats.listen`, and effective active ACME challenge ports (matching `fillTLSConfig` logic).
- Wire `transport.type == "faketcp"` in `fillConn`: call `faketcp.Listen`, extract `BoundFamilies()`, call `firewall.SetupFakeTCPBlockRST` (unless `DisableFirewall`), attach `hyConfig.Cleanup`, wrap with `c.wrapObfs`.
- Force `DisableGSO = true` + `DisablePathMTUDiscovery = true` in `fillQUICConfig`.
- Roll back `hyConfig.Conn` and `hyConfig.Cleanup` if any filler after `fillConn` fails in `serverConfig.Config()`; refactor `runServer` (including `serveErrChan` & `server.NewServer` errors) so `s.Close()` / `hyConfig.Cleanup.Close()` always run before `logger.Fatal`.
- Update `server_test.yaml` (`disableFirewall: true` for `assertAllFieldsSet`) and add unit tests in `server_test.go` covering config parsing, GSO/PMTUD flags, ACME/masquerade/trafficStats port conflict checks, and rollback behavior.
- Run full test suite across `core`, `extras`, and `app` + cross-compile check (`GOARCH=arm64`, `GOARCH=mipsle`, `GOOS=windows` stub compilation).

**Verification:** `go test ./...` across workspace modules and cross-platform `go build`.
