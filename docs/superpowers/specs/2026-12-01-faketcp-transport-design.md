# Hysteria 2 Linux 原生 FakeTCP 传输层设计规格

- **日期**：2026-12-01
- **状态**：已通过技术评审（待用户确认）
- **目标范围**：Linux 平台（含老旧 Linux 内核及 OpenWrt 路由器）客户端与服务端原生 FakeTCP 传输层实现

---

## 1. 背景与目标

部分网络环境（如运营商 UDP 限速或阻断）会导致基于 QUIC/UDP 的 Hysteria 2 性能严重下降或无法连接。当前仓库虽已集成基于外部 `mimic` 程序（eBPF/XDP）的 UDP 伪装方案，但 `mimic` 需要较新的 Linux 内核（5.x/6.x）、完整 eBPF/BTF 支持以及独立安装的外部二进制，在老旧 Linux 主机和 OpenWrt 路由器上难以部署。

本设计的目标是在**不改动 `core` 核心协议栈**的前提下，为 Hysteria 2 新增纯 Go、零新增第三方依赖的 Linux 原生 FakeTCP 传输层：
1. **极低系统门槛**：兼容 Linux 3.2+（满足 Go 运行时即可），纯 Go 静态编译，兼容 OpenWrt 各架构（`mips`/`arm`/`arm64`/`x86_64`）及 `fw3` (`iptables`) / `fw4` (`nftables`)。
2. **完整的状态机伪装**：实现伪三次握手、字节级递增 `Seq`/`Ack`、Linux 风格 TCP Options（MSS、SACK Permitted、Timestamps、Window Scale），支持 IPv4 与 IPv6 双栈。
3. **自动管理防 RST 防火墙规则**：复用现有 `app/internal/firewall` 在 `nf_conntrack` 之前屏蔽内核发出的 `RST`，退出或异常时自动清理，并支持配置开关交由用户手动管理。
4. **高可测试性**：将底层原始套接字收发抽象为可替换接口，核心协议与 QUIC 端到端集成测试无需 root 权限即可稳定运行。

### 非目标（YAGNI）
- 本阶段不支持 Windows / macOS / BSD（非 Linux 平台明确返回不支持错误）。
- 不做 TCP 可靠重传与流重组（丢包恢复与拥塞控制完全交由上层 QUIC 处理，避免 TCP-over-TCP 性能退化）。
- 不与外部工具（如 `mimic`、`udp2raw`）保持线缆格式兼容。
- 不支持与端口跳跃（`udphop`）、`mimic` 或 `realm` NAT 打洞同时启用。

---

## 2. 模块划分与架构边界

整体链路分层如下：

```
QUIC (core/client, core/server)
  │  net.PacketConn
  ▼
Obfs (extras/obfs: Salamander / Gecko, 可选)
  │  net.PacketConn
  ▼
FakeTCP (extras/transport/faketcp)
  ├── tcp.go          纯 Go TCP 头部、Options、IPv4/IPv6 校验和编解码
  ├── session.go      伪三次握手状态机、Seq/Ack 演进、会话表与空闲 GC
  ├── conn.go         客户端/服务端统一 net.PacketConn 实现（管理 []packetWire、队列与 deadline）
  ├── wire.go         packetWire 内部收发抽象（供 raw_linux 与内存测试实现）
  ├── raw_linux.go    Linux SOCK_RAW(IPPROTO_TCP)、占位 socket、cBPF 过滤、IP_PKTINFO
  └── raw_other.go    非 Linux stub（返回 ErrUnsupported）
  │
app/internal/sockopts
  └── sockopts.go / sockopts_linux.go
      新增 FDControlFunc() 导出基于 fd 的 BindInterface / FirewallMark 回调
  │
app/internal/firewall
  └── firewall_linux.go / firewall_others.go
      新增 SetupFakeTCPBlockRST()（nftables priority -300 优先，iptables raw -> filter 回退）
  │
app/cmd
  ├── client.go / ping.go / speedtest.go   客户端 transport.type=faketcp 与防火墙生命周期
  └── server.go                            服务端新增 Transport 配置段、校验与 Cleanup 接入
```

### Go 模块依赖变更
- `extras/go.mod`：将已存在的 `golang.org/x/sys` 提升为直接依赖（不引入任何新的外部包，无需联网下载新依赖）。

### 对外接口契约（`extras/transport/faketcp`）

```go
type Options struct {
    HandshakeTimeout time.Duration      // 客户端伪三次握手总超时，默认 5s
    IdleTimeout      time.Duration      // 服务端会话空闲回收时间，默认 120s
    Control          func(fd int) error // 可选底层 socket fd 控制回调（绑定网卡、fwmark 等）
}

// BoundFamilies 由 Listen 返回的 Conn 实现，便于服务端精确知晓实际绑定的协议族
type BoundFamilies interface {
    BoundFamilies() (ipv4, ipv6 bool)
}

// 客户端：发起伪三次握手，成功后返回实现 net.PacketConn 的连接
func Dial(remoteAddr *net.UDPAddr, opts Options) (net.PacketConn, error)

// 服务端：绑定监听地址并返回实现 net.PacketConn（同时实现 BoundFamilies）的多会话连接
func Listen(listenAddr *net.UDPAddr, opts Options) (net.PacketConn, error)
```

- 上层 `quic-go` 与 `obfs` 仅感知 `*net.UDPAddr` 与 `net.PacketConn`，无需感知底层为 FakeTCP。
- **地址规范化约束**：所有从 `net.IP` 转换到 `netip.Addr` 的入口必须调用 `.Unmap()`，消除 `::ffff:a.b.c.d`（IPv4-mapped IPv6）导致协议族判定错误和会话表查表失败的问题。
- **`quic-go` 兼容性要求**：
  - `conn` 实现 `SetReadBuffer(int) error`、`SetWriteBuffer(int) error`（透传 `SO_RCVBUF`/`SO_SNDBUF` 到所有底层 raw socket）与 `SetDeadline(time.Time) error`；
  - 并在创建 raw socket 时主动设置合理的默认收发缓冲区（如 4MB/2MB，内核允许范围内尽量放大），因为 `extras/obfs/conn.go` 仅在底层实现 `SyscallConn()` 时透传缓冲区调整；
  - `conn` **明确不实现** `SyscallConn()` 或 `ReadMsgUDP`，防止 `quic-go` 对 FakeTCP 尝试调用 UDP OOB/GRO 系统调用。

### 内部抽象（`packetWire`）

```go
type rawPacket struct {
    LocalIP  netip.Addr // 本地 IP（IPv4 入包由 IP 头提取；IPv6 offload 模式下可为空）
    RemoteIP netip.Addr // 对端 IP（始终 Unmap 规范化）
    Payload  []byte     // 纯 TCP 报文（不含 IP 头）
}

type packetWire interface {
    ReadPacket(buf []byte) (pkt rawPacket, err error)
    WritePacket(localIP, remoteIP netip.Addr, tcpSegment []byte) error
    // ChecksumOffload 返回 true 表示由内核负责 TX 校验和填充与 RX 校验和验证（Linux IPv6 IPV6_CHECKSUM=16）；
    // 返回 false 表示由 Go 用户态计算 TX 校验和并在 RX 验证校验和（Linux IPv4 与测试 memWire）。
    ChecksumOffload() bool
    IsIPv6() bool
    LocalPort() uint16
    LocalAddr() net.Addr
    SetReadDeadline(t time.Time) error
    SetWriteDeadline(t time.Time) error
    SetReadBuffer(bytes int) error
    SetWriteBuffer(bytes int) error
    Close() error
}
```

- `conn` 内部持有 `wires []packetWire`（客户端或单栈服务端为 1 个，双栈服务端最多 2 个），为每个 `wire` 启动独立读协程直接写入共享的有界接收队列，避免二次排队和多余拷贝。

---

## 3. 线缆格式、状态机与数据流

### 3.1 TCP 头部模板与校验和
所有数据包均为纯 Go 编解码，使用 `sync.Pool` 复用读写缓冲区，**缓冲区大小固定为 `4096` 字节**（足以容纳 `obfs: gecko` 填充后的最大报文加 IP/TCP 头，避免静默截断）：

| 报文类型 | TCP 头长度 | DataOffset | Flags | Options 内容 |
| :--- | :--- | :--- | :--- | :--- |
| 握手包（客户端） | 40 字节 | 10 | `SYN` | `MSS`(v4:1460 / v6:1440) + `SACK Permitted` + `Timestamps(TSval, 0)` + `NOP` + `Window Scale(7)` |
| 握手响应（服务端） | 40 字节 | 10 | `SYN \| ACK` | 同上，`TSecr` 回显客户端 `TSval` |
| 握手确认 | 32 字节 | 8 | `ACK` | `NOP` + `NOP` + `Timestamps(TSval, TSecr)` |
| 数据包 | 32 字节 | 8 | `PSH \| ACK` | `NOP` + `NOP` + `Timestamps(TSval, TSecr)` |
| 优雅关闭 | 32 字节 | 8 | `FIN \| ACK` | `NOP` + `NOP` + `Timestamps(TSval, TSecr)` |

- `Window` 字段填充典型值 `64240`（`0xfaf0`）。
- `TSval` 采用进程单调时钟毫秒数叠加每会话随机偏移，`TSecr` 回显对端最近一次报文中的 `TSval`。
- **校验和策略（与 `packetWire.ChecksumOffload()` 严格对齐）**：
  - `ChecksumOffload() == false`（Linux IPv4 Raw Socket 与内存测试 `memWire`）：
    - **TX**：纯 Go 按 IPv4/IPv6 伪头部计算并写入完整 TCP 校验和；
    - **RX**：纯 Go 必须校验 TCP 校验和，校验失败或头长度非法（`< 20` 或 `> len`）直接丢弃。
  - `ChecksumOffload() == true`（Linux IPv6 Raw Socket 开启 `IPV6_CHECKSUM=16`）：
    - **TX**：发送前强制将字节 `16..17`（校验和字段）置零，由内核使用路由选定的源 IPv6 自动计算填充；
    - **RX**：内核已完成校验和校验并丢弃错误报文，用户态仅校验头长度与端口合法性。

### 3.2 伪三次握手与会话生命周期

#### 客户端（`Dial`）
1. 通过 `crypto/rand` 生成 32 位初始序列号 `ISN` 与时间戳随机偏移。
2. 发送 `SYN` 包，进入 `synSent` 状态，并按指数退避重发 `SYN`（间隔 `500ms` -> `1s` -> `2s`，受 `HandshakeTimeout` 限制，默认 `5s`）。握手阶段同步阻塞读取 `wire`（使用 `wire.SetReadDeadline` 控制重试与总超时）。
3. 收到匹配 `srcPort == remotePort`、`dstPort == localPort`、`Flags == SYN|ACK` 且 `Ack == ISN + 1` 的报文后：
   - 记录 `peerSeq = seg.Seq`、`peerTSval = seg.TSval`；
   - 更新 `localSeq = ISN + 1`、`ackNum = peerSeq + 1`；
   - 立即回复 `ACK` 报文，切换为 `established` 状态，清除 `wire` 读超时，启动后台读协程，`Dial` 返回 `net.PacketConn`。
4. 若超时未收到匹配 `SYN+ACK`，关闭底层 `wire` 与占位 socket，返回握手超时错误。
5. **进入 `established` 后的控制包处理**：
   - 收到重复的 `SYN+ACK`（说明服务端未收到客户端的 `ACK`）：重发一次纯 `ACK`（带当前 `localSeq`/`ackNum`），保持连接；
   - 收到非预期/伪造的 `RST`：忽略（增强对中间设备 RST 注入的抗性，连接存活性交由上层 QUIC 超时判断）；
   - 收到 `FIN`：忽略或交由 QUIC 空闲超时触发重连。

#### 服务端（`Listen`）
服务端维护并发安全的会话表 `map[netip.AddrPort]*session`（键为规范化 Unmap 后的客户端 IP + 端口），默认最大空闲超时 `120s`；为防御 SYN 扫描占满内存，对半连接（`synReceived`）采用更短超时（`15s`）并限制最大半连接数（默认 `4096`，超限时丢弃新 `SYN`），后台定时（每 `15s`）清理过期会话：
1. 收到 `SYN`（`SYN` 置位且 `ACK` 未置位）：
   - **重复 `SYN` 幂等处理**（防止 RTT > 重试间隔时握手死锁）：
     - 若该 `sessionKey` 已存在且处于 `synReceived` 且 `seg.Seq == s.peerISN`，视为客户端 `SYN` 重传，**复用原有 `serverISN`** 重发相同的 `SYN+ACK`；
     - 若该 `sessionKey` 已存在且处于 `established` 且 `seg.Seq == s.peerISN`，视为网络延迟到达的旧 `SYN` 重传，**直接忽略**（不重置活跃会话）；
   - **新连接或重连**：若会话不存在，或 `seg.Seq != s.peerISN`（客户端断线后复用同端口发起新握手），则创建/重置会话，记录 `peerISN = seg.Seq`、`localIP = pkt.LocalIP`、`wire` 指针与 `ackNum = seg.Seq + 1`，生成新的随机 `serverISN`，回发 `SYN+ACK`（`Seq = serverISN`, `Ack = seg.Seq + 1`），状态设为 `synReceived`（`localSeq = serverISN + 1`）。
2. 收到 `ACK`（可带或不带 `PSH` 与负载）：
   - 若会话处于 `synReceived` 且 `seg.Ack == localSeq`，切换为 `established`；若该包已携带负载（容忍纯 `ACK` 丢包），立即推进 `ackNum` 并将负载入队交给 `ReadFrom()`。
   - 若会话处于 `established` 且携带非空负载，推进 `ackNum`、更新 `peerTSval` 与 `lastSeen`，将负载入队交给 `ReadFrom()`。
3. 收到无匹配会话的孤立数据包或 `FIN`/`RST`：
   - 孤立非 `SYN` 包静默丢弃（不回 `RST`，由客户端 QUIC 超时重连重新发起 `SYN`）；
   - 收到匹配会话的 `FIN|ACK` 且 `seg.Ack` 与当前 `localSeq` 一致（或位于近期发送窗口内）时清理该会话（抵御路径外伪造的裸 `FIN`）；对未认证 `RST` 直接忽略，依靠合法 `FIN|ACK` 与空闲超时清理。

#### 数据阶段（`WriteTo` / `ReadFrom` / `SetReadDeadline` / `Close`）
- **有界接收队列与防死锁**：
  - 接收队列固定容量 `1024`（参考 `extras/transport/udphop/conn.go`）。后台读协程入队采用非阻塞 `select`（队列满时直接丢弃新包并将 buffer 归还 `sync.Pool`），确保 `Close()` 等待读协程退出时**永不死锁**。
- **`SetReadDeadline` / `SetDeadline`**：
  - 后台读协程持续排空 `wires`，**不把** `conn.SetReadDeadline` 转发给运行中的 `wire`（避免误中断读协程）；
  - `conn` 在 `ReadFrom` 等待接收队列时通过独立的 deadline 状态 + 通知通道（`deadlineNotify`）与定时器精确实现超时返回 `os.ErrDeadlineExceeded`。
- **`WriteTo(p, addr)`**：
  - 查找目标会话（客户端固定指向对端会话，服务端按 Unmap 后的 `addr` 查表；若服务端会话不存在或已过期被回收，静默丢弃并返回 `(len(p), nil)`，交由 QUIC 层重传/超时处理）。
  - 加锁获取并递增 `Seq`：`sendSeq := s.localSeq; s.localSeq += uint32(len(p))`。
  - 构造 `PSH|ACK`（带当前 `Ack` 与 `TSval/TSecr`）并通过对应 `wire.WritePacket` 发送。
- **`ReadFrom(p)`**：
  - 从接收队列取出数据包，拷贝到 `p`（归还 buffer 到 `sync.Pool`），返回 `(n, *net.UDPAddr, nil)`。
  - 更新 `ackNum` 时使用模 $2^{32}$ 有符号比较 `int32(newEnd - s.ackNum) > 0` 单调推进，防止乱序包导致 `Ack` 倒退。
- **`Close()`**：
  - 幂等关闭（`sync.Once`）；客户端先发送一次 `FIN|ACK` 帮助 NAT/防火墙快速释放连接状态；
  - 关闭所有 `wires` 与占位 socket，关闭 `closeChan` 唤醒阻塞中的 `ReadFrom()` 返回 `net.ErrClosed`，并通过 `sync.WaitGroup` 等待所有后台读协程与 GC 协程完全退出。

### 3.3 MTU 与 GSO 处理
- 带 Timestamps 的 TCP 头为 32 字节（比 8 字节 UDP 头多 24 字节）。
- 启用 FakeTCP 时，客户端与服务端均强制设置：
  - `QUICConfig.DisableGSO = true`
  - `QUICConfig.DisablePathMTUDiscovery = true`
- QUIC 默认保守包长（约 1200–1252B）叠加 IPv6(40B) + TCP(32B) 后仍低于 1492（PPPoE MTU），避免触发分片丢包。

---

## 4. Linux 底层实现与防火墙防 RST

### 4.1 Raw Socket、端口占位与多网卡源 IP（`raw_linux.go`）
1. **端口占位（Dummy TCP Socket）**：
   - 客户端：`socket(AF_INET/AF_INET6, SOCK_STREAM|SOCK_CLOEXEC, 0)` + `bind(0)`（不调用 `connect` 或 `listen`），读取内核分配的临时 `localPort` 并保持 fd 打开直至 `Close()`，防止内核将该端口分配给其他进程。
   - 服务端：对监听端口 `bind()` dummy TCP socket（不调用 `listen`），端口已被其他服务占用时立即返回 `EADDRINUSE`：
     - 显式 IPv4（如 `0.0.0.0:443` 或 `192.0.2.1:443`）：仅绑定 IPv4；
     - 显式 IPv6（如 `[2001:db8::1]:443`）：仅绑定 IPv6；
     - 通配监听（如 `:443` 或 `[::]:443`，当 `listenAddr.IP == nil || listenAddr.IP.Equal(net.IPv6zero)`）：先绑定 IPv4（端口为 `0` 时由内核分配端口 `P`），再以 `IPV6_V6ONLY=1` 绑定 IPv6 到同一端口 `P`；若内核禁用 IPv6 导致 `EAFNOSUPPORT`，优雅降级为仅 IPv4。
     - `LocalAddr()` 始终返回解析后的 `*net.UDPAddr`（含真实分配端口 `P`）。
2. **Raw Socket 与 Go `netpoll` 集成**：
   - 使用 `unix.Socket(domain, unix.SOCK_RAW|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, unix.IPPROTO_TCP)` 创建原始套接字。
   - 若提供了 `Options.Control`，立即对 raw fd 执行（支持 `SO_BINDTODEVICE`、`SO_MARK` 等）。
   - 对于指定具体 IP 的服务端监听，额外对 raw socket 执行 `unix.Bind` 绑定该具体 IP：其中 IPv4 路径因 `pkt.LocalIP.IsValid()` 有效，在用户态再次核验 `pkt.LocalIP == bindIP`；IPv6 路径因 `unix.Bind` 已由内核 `__raw_v6_lookup` 严格过滤目的 IP 并固定源 IP，不再对空 `pkt.LocalIP` 做用户态比对。
   - 通过 `os.NewFile(uintptr(fd), ...)` 封装并调用 `SyscallConn()` 接入 Go 运行时 epoll 轮询器，原生支持 `SetReadDeadline` / `SetWriteDeadline` 以及 `Close()` 立即打断阻塞读取。
   - **`Sendto` / `Sendmsg` 地址端口必须为 `0`**：Linux `rawv6_sendmsg` 对非零 `SockaddrInet6.Port` 会返回 `EINVAL`，因此在 IPv4 与 IPv6 构造 `unix.SockaddrInet4` / `unix.SockaddrInet6` 时统一将 `Port` 设为 `0`。
3. **IPv4 收包截断防护与多网卡源 IP（兼容 OpenWrt 多 WAN/LAN）**：
   - **IPv4 RX**：内核交付数据包含 IPv4 头，校验 `n >= 20`、`ihl := int(buf[0]&0x0f) * 4`（`ihl >= 20`）、`totLen := int(binary.BigEndian.Uint16(buf[2:4]))` 满足 `totLen >= ihl+20 && totLen <= n`，按 `buf[ihl:totLen]` 切片（防止二层 padding 污染 TCP 长度），并提取 `srcIP = buf[12:16]` 与 `dstIP = buf[16:20]`。
   - **IPv4 TX**：
     - 客户端建连前通过原始 UDP socket 执行路由探测：**先执行 `Options.Control(probeFd)`**，再 `unix.Connect(probeFd, remoteSockaddr)` + `unix.Getsockname(probeFd)` 获取内核路由表选定的精确出口源 IPv4；
     - 服务端通配多网卡场景下，发送 IPv4 包时使用 `unix.Sendmsg` 附带 `IP_PKTINFO`（设置 `Spec_dst = session.localIP`），保证内核发出的实际 IPv4 源地址与 TCP 校验和使用的 `session.localIP` 严格一致。
4. **IPv6 校验和与收发**：
   - 创建 `AF_INET6` raw socket 后设置 `unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_CHECKSUM, 16)`，`ChecksumOffload()` 返回 `true`；收包时内核自动剥离 IPv6 头，缓冲区字节 0 即为 TCP 头。

### 4.2 cBPF 端口过滤（兼容老旧内核）
通过 `SO_ATTACH_FILTER` 挂载经典 BPF（Linux 2.2+ 支持，不依赖 eBPF/BTF）：
- **IPv4 过滤器**：
  1. 分片检查：`ldh [6]`，`jset #0x1fff` -> 丢弃非首片（避免分片被误解析为 TCP 端口）；
  2. `ldx 4*([0]&0xf)` 加载 IPv4 头长度到 `X`；
  3. `ldh [x + 2]` 比对目的端口 `== localPort`；
  4. 客户端模式额外执行 `ldh [x + 0]` 比对源端口 `== remotePort`；
  5. 匹配返回 `0xffffffff`，否则返回 `0`。
- **IPv6 过滤器**：
  1. `ldh [2]` 比对目的端口 `== localPort`；
  2. 客户端模式额外执行 `ldh [0]` 比对源端口 `== remotePort`；
  3. 匹配返回 `0xffffffff`，否则返回 `0`。
- **降级策略**：若精简内核不支持 `SO_ATTACH_FILTER` 导致设置失败，不阻断启动，依赖用户态端口比对逻辑兜底过滤。

### 4.3 防火墙防 RST（`app/internal/firewall`）
在 [app/internal/firewall/firewall_linux.go](file:///home/sheldon/my-code/hysteria/app/internal/firewall/firewall_linux.go) 中新增：

```go
type FakeTCPRSTRule struct {
    IsServer   bool
    IPs        []net.IP // 服务端：可选具体绑定 IP（空表示匹配全部）；客户端：必填目标服务端解析出的全部 IP（支持多 A/AAAA 记录）
    Port       uint16   // 服务端：本地监听端口；客户端：目标服务端端口
    EnableIPv4 bool     // 显式指定是否安装 IPv4 规则（区分 0.0.0.0 单栈与通配双栈/降级单栈）
    EnableIPv6 bool     // 显式指定是否安装 IPv6 规则
}

func SetupFakeTCPBlockRST(rule FakeTCPRSTRule) (io.Closer, error)
```

- **后端选择**：复用现有的 `HYSTERIA_FIREWALL_BACKEND` 环境变量及自动检测逻辑（优先 `nft`，回退 `iptables`/`ip6tables`）。
- **在 `nf_conntrack` 之前拦截内核 `RST`（关键，避免破坏 OpenWrt `fw3`/`fw4` 的 `ct state invalid drop`）**：
  - Linux `nf_conntrack` 在 `OUTPUT` 钩子上的优先级为 `-200`。若在 `priority 0` 丢弃 `RST`，内核发出的 `RST` 会先被 `conntrack` 看到并把连接标为 `CLOSE`/`INVALID`，导致 OpenWrt 默认防火墙丢弃后续 FakeTCP 流量。
  - **`nftables` 实现**：
    - 创建带唯一实例后缀的独立表 `table <family> hysteria_ftcp_<hash>_<rand>`（避免同一主机并发运行 `client` 和 `ping`/`speedtest` 时共享表名互相删除规则）；
    - 使用 `chain output { type filter hook output priority -300; policy accept; }`（`priority -300` 使用标准 `nft_chain_filter`，**不需要** `kmod-ipt-raw`，但会在 `conntrack` `-200` 之前执行！）；
    - 服务端规则：`[ip/ip6 saddr <IP>] tcp sport <port> tcp flags & rst != 0 drop`；
    - 客户端规则（对每个解析出的对应协议族 IP 各加一条）：`ip/ip6 daddr <IP> tcp dport <port> tcp flags & rst != 0 drop`；
    - `Close()` 时 `delete table` 原子清理。
  - **`iptables` / `ip6tables` 实现**：
    - 优先尝试写入 `raw` 表：`-t raw -I OUTPUT 1 ... -p tcp --tcp-flags RST RST -j DROP`（在 `conntrack` 之前执行）；
    - 若 `-t raw` 执行失败（例如未安装 `kmod-ipt-raw` 的老旧精简 OpenWrt），**自动回退**到 `-t filter -I OUTPUT 1 ... -p tcp --tcp-flags RST RST -j DROP`；
    - `Close()` 时按实际写入的表执行对应 `-D OUTPUT` 删除。
- **部分失败回滚与客户端双栈降级**：
  - 安装多协议族或多 IP 规则过程中若发生致命失败，立即调用已注册的 `cleanup.Close()` 回滚所有已安装的规则再返回错误，杜绝内核规则泄漏。
  - **客户端双栈域名在纯 IPv4 OpenWrt 上的降级**：若客户端域名同时解析出 A 和 AAAA 记录，当 IPv4 防火墙规则已成功安装，而 IPv6 规则因宿主机无 `ip6tables` 或内核禁用 IPv6 失败时，允许记录警告并跳过 IPv6 规则（不阻断 IPv4 连接）；服务端则保持严格校验（因为服务端传入的 `EnableIPv4`/`EnableIPv6` 已来自 `BoundFamilies()` 的真实内核探测结果）。

---

## 5. 配置结构、校验与错误处理

### 5.1 YAML 配置 Schema

客户端配置（[app/cmd/client.go](file:///home/sheldon/my-code/hysteria/app/cmd/client.go)）：
```yaml
transport:
  type: faketcp               # 可选值: "" / "udp" / "faketcp"
  faketcp:
    handshakeTimeout: 5s      # 可选，默认 5s（合法范围 1s~60s）
    disableFirewall: false    # 可选，默认 false（自动管理防 RST 规则）
```

服务端配置（[app/cmd/server.go](file:///home/sheldon/my-code/hysteria/app/cmd/server.go)，在 `serverConfig` 中新增 `Transport serverConfigTransport` 字段）：
```yaml
transport:
  type: faketcp               # 可选值: "" / "udp" / "faketcp"
  faketcp:
    idleTimeout: 120s         # 可选，默认 120s（合法范围 10s~3600s）
    disableFirewall: false    # 可选，默认 false（自动管理防 RST 规则）
```

> 同步更新 `client_test.yaml` / `client_test.go` 与 `server_test.yaml` / `server_test.go`，并将测试 fixture 中的 `disableFirewall` 设为 `true`（非零值），确保通过 `assertAllFieldsSet` 全字段覆盖检查。

### 5.2 校验顺序、冲突规则与防规则泄漏
1. **纯校验优先于任何系统副作用**：
   - 客户端在 `runClient`/`runPing`/`runSpeedtest` 启动防火墙前，**先执行 `parseURI()`** 再执行 `validateFakeTCP()`（校验 `transport` 配置、拒绝 `realm://`、拒绝 `udphop` 多端口、拒绝与 `mimic` 同时启用、拒绝 `fdControlUnixSocket`、校验 `handshakeTimeout` 范围），确保解析 URI 或非法配置时绝不残留防火墙规则。
   - 服务端将 `validateFakeTCP()` 置于 `fillConn()` 之前执行（并在 `parseServerRealmAddr()` 之前校验 `faketcp` 与 `realm` 互斥），具体校验项包括：
     - 与 `mimic.enabled == true` 互斥；
     - 与端口范围监听（`len(portUnion) > 0`）互斥；
     - 与 `realm` 监听互斥；
     - 规范化空 `listen` 为 `":443"` 并解析出监听端口 `listenPort` 后，检查其不与以下本机 TCP 端口冲突：
       - `masquerade.listenHTTP`、`masquerade.listenHTTPS` 与 `trafficStats.listen` 的端口；
       - **实际生效的 ACME 挑战 TCP 端口**（与 `app/cmd/server.go` 中 `fillTLSConfig` 逻辑保持一致：`acme.type == "dns"` 无 TCP 端口；启用 HTTP-01 时检查 `80` 或对应 `altPort`/`altHTTPPort`；启用 TLS-ALPN-01 时检查 `443` 或对应 `altPort`/`altTLSALPNPort`；例如 `acme.type == "http"` 时 TLS-ALPN-01 被自动禁用，因此 `listen: ":443"` + `acme.type: "http"` 合法放行）；
     - 校验 `idleTimeout` 范围（`10s~3600s`）。
2. **多 IP 域名解析与防防火墙规则泄漏**：
   - **客户端**：参照 `mimicServerAddrs()` 模式，在 `startFakeTCPFirewall()` 中解析服务端主机名的**全部** A/AAAA 记录，将全部解析到的 IP 交给 `SetupFakeTCPBlockRST`（单 `io.Closer` 统一管理），确保 `NewReconnectableClient` 断线重连切到另一解析 IP 时仍受防 RST 规则保护。
   - **避免 `logger.Fatal` 跳过 `defer`**：在 `runClient`、`runPing`、`runSpeedtest`（包括其并发的 `runSingleTest`）、`runServer`（包括 `serveErrChan` 错误分支）中，将包含防火墙/资源清理的主体逻辑封装到返回 `error` 的内部函数（或将协程错误通过 channel 回传主函数），确保 `defer cleanup.Close()` / `s.Close()` 在 `logger.Fatal` 退出前**100% 被执行**。
   - **服务端失败回滚**：在 `serverConfig.Config()` 中，若 `fillConn` 之后的任意 filler（`fillTLSConfig`、`fillAuthenticator`、`fillMasqHandler` 等）失败，立即关闭已创建的 `hyConfig.Conn` 与 `hyConfig.Cleanup`；在 `runServer` 中若 `server.NewServer(hyConfig)` 失败，同样确保 `hyConfig.Cleanup.Close()` 与 `hyConfig.Conn.Close()` 被调用（两者关闭均幂等）。
3. **错误提示**：
   - 遇到 `EPERM` / `EACCES` 明确提示缺少 `root` 或 `CAP_NET_RAW` / `CAP_NET_ADMIN` 权限，并提示可通过 `disableFirewall: true` 改为手动维护防火墙规则；
   - 非 Linux 平台返回明确错误 `faketcp transport is only supported on Linux`。

---

## 6. 测试计划

所有核心测试均支持在**普通无 root 权限环境**运行（`go test ./...`）：

1. **TCP 编解码与校验和单测（`extras/transport/faketcp/tcp_test.go`）**：
   - IPv4/IPv6 校验和与已知标准报文比对；
   - SYN / SYN+ACK / ACK / PSH+ACK / FIN+ACK 编解码往返一致（含 40B/32B Options）；
   - 畸形/截断报文、非法 DataOffset、校验和错误报文安全拒绝。
2. **伪握手与状态机单测（`extras/transport/faketcp/conn_test.go`）**：
   - 基于内存 `memWire`（支持可控丢包、乱序、延迟、模拟 `ChecksumOffload=true/false`）验证：
     - 正常三次握手与双向收发；
     - `SYN` 丢包退避重试成功 / 超时失败；
     - **重复 `SYN` 幂等测试**（客户端在 RTT 较大时重发相同 `ISN` 的 `SYN`，服务端复用 `serverISN` 正常建连无死锁）；
     - 纯 `ACK` 丢包后客户端首包 `PSH+ACK` 推动服务端进入 `established` 并正常交付负载；
     - 重复 `SYN+ACK` 重发 `ACK`、忽略伪造 `RST`；
     - `Seq` 随负载字节递进及 `uint32` 回绕；乱序包不倒退 `Ack`；
     - 同四元组客户端重连（新 `ISN` 的 `SYN`）自动重置服务端会话；
     - 服务端半连接超时/上限保护与空闲会话 GC 回收；
     - 有界队列满时丢包不阻塞、`SetReadDeadline` 精确触发 `os.ErrDeadlineExceeded`、`Close()` 后通过 `WaitGroup` + `runtime.NumGoroutine()` 验证零 goroutine 泄漏。
3. **QUIC 端到端集成测试（`extras/transport/faketcp/integration_test.go`）**：
   - 通过内存 `memWire` 将 `faketcp` 客户端与服务端直连，运行完整的 `core/client` ↔ `core/server` Hysteria 2 认证、TCP 代理与 UDP Datagram 代理测试（含叠加 `obfs` 混淆场景）。
4. **Linux cBPF 与防火墙单测**：
   - `extras/transport/faketcp/raw_linux_test.go`：验证 IPv4（含分片检查）与 IPv6 客户端/服务端 cBPF 过滤字节码偏移与端口匹配，以及 IPv4 `TotalLength` 切片边界检查；
   - `app/internal/firewall/firewall_linux_test.go`：使用 mock `commandRunner` 验证：
     - `nft` `priority -300` 与唯一实例表名生成及 `delete table` 清理；
     - `iptables`/`ip6tables` 优先 `-t raw` 并在失败时自动回退 `-t filter` 及对应 `-D` 清理；
     - 服务端单栈（`0.0.0.0` / IPv4 降级）与双栈，客户端多 IP 解析，以及中途失败自动回滚。
5. **配置解析与校验单测（`app/cmd/client_test.go`, `app/cmd/server_test.go`）**：
   - 全字段解析（通过 `assertAllFieldsSet`，fixture 中 `disableFirewall: true`）；
   - `DisableGSO` / `DisablePathMTUDiscovery` 自动联动验证；
   - 与 `mimic`、`udphop`、`realm`、`fdControlUnixSocket`、`masquerade.listenHTTP`/`listenHTTPS`、`acme` 443 冲突及超时范围越界等互斥校验全覆盖。
