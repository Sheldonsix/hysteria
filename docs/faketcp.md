# Hysteria 2 原生 FakeTCP 使用说明与方案对比

原生 FakeTCP 传输层（`transport.type: faketcp`）将 Hysteria 2 的 QUIC 数据报直接封装在纯 Go 实现的伪 TCP 报文中（含伪三次握手、字节级 `Seq`/`Ack` 递增与 Linux 风格 TCP Options），用于绕过运营商或网络环境对 UDP 的限速、QoS 或阻断。

相比需要新内核与外部程序的 `mimic` / `phantun`，本方案**零外部二进制依赖、零 CGO、兼容 Linux 3.2+ 老旧内核与 OpenWrt（`fw3`/`fw4`）路由器**。

---

## 1. 环境与权限要求

| 项目 | 要求 |
| :--- | :--- |
| **操作系统** | 仅支持 **Linux**（客户端与服务端均支持；Windows/macOS 将返回不支持错误） |
| **内核版本** | Linux 3.2+（支持 `SOCK_RAW` + `IPPROTO_TCP`；经典 BPF `SO_ATTACH_FILTER` 若被精简内核裁剪会自动降级为用户态过滤） |
| **运行权限** | `SOCK_RAW` 需要 **`root`** 或 `CAP_NET_RAW`；监听 `<1024` 端口的占位 TCP bind 额外需要 `CAP_NET_BIND_SERVICE`；自动执行 `nft`/`iptables` 需要 **`root`** 或通过 systemd `AmbientCapabilities` 继承 `CAP_NET_ADMIN` |
| **OpenWrt 防火墙** | 自动适配 `fw4`（`nftables`）与老版本 `fw3`（`iptables`/`ip6tables`），无需额外依赖外部守护进程 |

> **非 root 权限说明**：直接给二进制 `setcap cap_net_raw,cap_net_admin+ep` 时，Linux 不会将非 root 进程的文件 capabilities 跨越 `execve()` 传递给外部 `nft` / `iptables` 子进程。非 root 运行推荐以下两种方式之一：
> 1. **预先配置防火墙（推荐）**：以 `root` 提前安装好防 RST 规则并设置 `disableFirewall: true`，然后仅授予最小权限：
>    ```bash
>    sudo setcap cap_net_raw,cap_net_bind_service+ep /path/to/hysteria
>    ```
>    （若监听端口 `>= 1024` 可省略 `cap_net_bind_service`。）
> 2. **使用 systemd `AmbientCapabilities`**：在 unit 的 `[Service]` 中配置 `AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN CAP_NET_BIND_SERVICE`（配合 `CapabilityBoundingSet`），子进程 `nft`/`iptables` 可正常继承 `CAP_NET_ADMIN`。

---

## 2. 交叉编译示例（Linux / OpenWrt）

纯 Go 静态编译，无 CGO 依赖：

```bash
# 常见 x86_64 Linux 服务端
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o hysteria-linux-amd64 ./app

# OpenWrt ARM64 路由器（如树莓派、NanoPi、MT7981/MT7986 等）
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o hysteria-linux-arm64 ./app

# OpenWrt MIPS Little-Endian 路由器（如 MT7621）
CGO_ENABLED=0 GOOS=linux GOARCH=mipsle GOMIPS=softfloat go build -trimpath -ldflags="-s -w" -o hysteria-linux-mipsle ./app

# OpenWrt ARMv7 路由器
CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=7 go build -trimpath -ldflags="-s -w" -o hysteria-linux-armv7 ./app
```

### 2.1 GitHub Actions 自动编译发布

仓库已内置 [`.github/workflows/faketcp-release.yml`](../.github/workflows/faketcp-release.yml)，支持两种触发方式自动运行测试、交叉编译全平台 Linux/OpenWrt 二进制并生成 `SHA256SUMS` 与 GitHub Release：

- **推送 `faketcp-v*` 标签自动发布**：
  ```bash
  git tag faketcp-v0.1.0
  git push origin faketcp-v0.1.0
  ```
- **在 GitHub Actions 页面手动触发**（`Build & Release FakeTCP` → `Run workflow`）：留空 `tag` 仅生成 Artifact；填入如 `faketcp-v0.1.0` 则直接发布对应 Release。

### 2.2 一键安装脚本（Linux `systemd` / OpenWrt `procd`）

脚本 [`scripts/install_faketcp.sh`](../scripts/install_faketcp.sh) 采用纯 POSIX `sh`，自动识别系统与架构、校验 `SHA256SUMS` 并配置开机自启服务：

```sh
# 交互式一键安装（Linux 默认引导服务端，OpenWrt 默认引导客户端）
curl -fsSL https://raw.githubusercontent.com/Sheldonsix/hysteria/master/scripts/install_faketcp.sh | sh

# OpenWrt（无 curl 时可用 wget）安装客户端并支持镜像加速前缀
wget -qO- https://raw.githubusercontent.com/Sheldonsix/hysteria/master/scripts/install_faketcp.sh | sh -s -- install --mode client --mirror https://ghfast.top/

# 使用本地已上传二进制离线安装
sh install_faketcp.sh install --mode client --binary ./hysteria-linux-arm64

# 仅升级二进制（保留现有配置并自动重启服务）
sh install_faketcp.sh upgrade

# 查看状态 / 卸载（加 --purge 同时删除配置目录）
sh install_faketcp.sh status
sh install_faketcp.sh uninstall --purge
```

---

## 3. 配置说明

### 3.1 服务端配置示例（`server.yaml`）

```yaml
listen: :443

transport:
  type: faketcp
  faketcp:
    idleTimeout: 120s         # 可选，会话空闲回收时间（合法范围 10s~3600s，默认 120s）
    disableFirewall: false    # 可选，默认 false（自动配置 nftables/iptables 屏蔽内核 RST，退出自动清理）

# 可选：支持直接叠加 obfs（如 salamander 或 gecko）增强抗检测能力
obfs:
  type: salamander
  salamander:
    password: your_obfs_password

# 证书配置：推荐自有证书，或使用 acme.type: http（80端口）/ dns（无本地端口冲突）
tls:
  cert: /etc/hysteria/server.crt
  key: /etc/hysteria/server.key

auth:
  type: password
  password: your_strong_password
```

> **提示**：云服务器安全组/防火墙必须放行监听端口的 **TCP** 入站流量（FakeTCP 模式下不再走 UDP）。

### 3.2 客户端配置示例（`client.yaml`，适用于 Linux / OpenWrt）

```yaml
server: your.server.com:443
auth: your_strong_password

transport:
  type: faketcp
  faketcp:
    handshakeTimeout: 5s      # 可选，伪三次握手总超时（合法范围 1s~60s，默认 5s）
    disableFirewall: false    # 可选，默认 false（按实际拨号的服务端 IP 动态管理防 RST，重连切换或退出时自动清理）

obfs:
  type: salamander
  salamander:
    password: your_obfs_password

# OpenWrt 多 WAN 场景可通过 quic.sockopts 绑定出口网卡或防火墙标记
# quic:
#   sockopts:
#     bindInterface: pppoe-wan
#     fwmark: 0x100

socks5:
  listen: 127.0.0.1:1080
```

`hysteria ping` 与 `hysteria speedtest` 子命令同样完整支持 FakeTCP，并会在启动/退出时自动管理各自的独立防火墙规则（不会干扰后台运行中的 `hysteria client`）。

### 3.3 防火墙后端切换与手动管理

- **强制指定防火墙后端**：默认优先 `nft`，找不到时自动回退 `iptables`。可通过环境变量覆盖：
  ```bash
  HYSTERIA_FIREWALL_BACKEND=iptables ./hysteria client -c client.yaml
  # 或
  HYSTERIA_FIREWALL_BACKEND=nftables ./hysteria server -c server.yaml
  ```
- **手动管理防 RST 规则**（配置 `disableFirewall: true` 时使用）：
  - **nftables（推荐，priority `-300` 在 conntrack 之前生效，不依赖 `kmod-ipt-raw`）**：
    ```bash
    # 服务端（监听端口 443）
    nft add table ip hysteria_ftcp_manual
    nft 'add chain ip hysteria_ftcp_manual output { type filter hook output priority -300; policy accept; }'
    nft add rule ip hysteria_ftcp_manual output tcp sport 443 tcp flags \& rst != 0 drop

    # 客户端（目标服务端 1.2.3.4:443）
    nft add table ip hysteria_ftcp_manual
    nft 'add chain ip hysteria_ftcp_manual output { type filter hook output priority -300; policy accept; }'
    nft add rule ip hysteria_ftcp_manual output ip daddr 1.2.3.4 tcp dport 443 tcp flags \& rst != 0 drop
    ```
  - **iptables（优先 `-t raw`；老 OpenWrt 无 `kmod-ipt-raw` 时改用 `-t filter`）**：
    ```bash
    # 服务端
    iptables -t raw -I OUTPUT 1 -p tcp --sport 443 --tcp-flags RST RST -j DROP

    # 客户端
    iptables -t raw -I OUTPUT 1 -d 1.2.3.4 -p tcp --dport 443 --tcp-flags RST RST -j DROP
    ```

---

## 4. 注意事项与常见问题

1. **互斥功能限制**
   - 不可与 `mimic` 同时启用（两者都在做 UDP→TCP 伪装）。
   - 不可与**端口跳跃**（客户端 `server: host:20000-30000` / 服务端端口范围监听）同时启用。
   - 不可与 `realm` NAT 打洞模式同时启用。
   - 客户端不可与 `quic.sockopts.fdControlUnixSocket` 同时启用（`bindInterface` 与 `fwmark` 正常支持）。

2. **服务端 TCP 端口独占冲突**
   - FakeTCP 会通过占位 TCP socket 占用监听端口，**不能**与以下服务共用同一 TCP 端口（配置校验阶段会自动拦截）：
     - `masquerade.listenHTTP` / `masquerade.listenHTTPS`
     - `trafficStats.listen`
     - 本机其他 TCP 服务（如 Nginx / Caddy）
     - 启用中的 ACME TCP 挑战端口：例如 `acme.type: tls`（默认占用 TCP 443）不能与 `listen: :443` 共存；但 **`acme.type: http`（仅占 80）或 `acme.type: dns` 可以与 `listen: :443` 正常共存**。

3. **MTU、ChromeParrot 与 GSO 自动调整**
   - 带 Timestamps 的伪 TCP 头为 32 字节（比 UDP 头多 24 字节）。启用 FakeTCP 时，客户端和服务端会自动强制关闭 `GSO` 与 `PMTUD`（`DisableGSO: true`、`DisablePathMTUDiscovery: true`），并将两端 `InitialPacketSize` 约束为 `1200`（客户端同时关闭 `ChromeParrot`，避免其把初始包强制放大到 `1250B`），使 `IPv6 (40B) + FakeTCP (32B) + Salamander (8B) + QUIC (1200B) = 1280B` 严格落在 IPv6 最小 MTU（`1280B`）与 PPPoE（`1492B`）安全预算内。
   - 若同时启用 `obfs.type: gecko`，两端配置校验会限制 `minPacketSize` / `maxPacketSize` 非负、不超过 **`1208`**（`IPv6 (40B) + FakeTCP (32B) + 1208B = 1280B`），且与默认值（`min=512`、`max=1200`）展开后满足 `minPacketSize <= maxPacketSize`。
   - 服务端防 RST 规则会在 FakeTCP 开始处理队列并回应 `SYN` 之前安装（即先绑定端口与 raw socket、安装规则、排空预启动队列、再启动收包循环）；但在绑定端口到防火墙规则生效的极短窗口内，Linux 内核仍可能对提前到达的 `SYN` 发送普通关闭端口的 `RST`。

4. **OpenWrt / 老旧 Linux 专属注意事项**
   - **OpenWrt `fw3`（`iptables`）与 `conntrack`**：老 OpenWrt 若未安装 `kmod-ipt-raw`，程序会自动回退到 `filter` 表 `OUTPUT` 链屏蔽 RST 并打印警告日志。如果路由器开启了严格的 `INVALID` 包丢弃策略导致连上后几秒断流，建议安装 `kmod-ipt-raw`（`opkg install kmod-ipt-raw`），或升级到使用 `nftables` 的 OpenWrt 22.03+（`fw4` 下 `priority -300` 无需额外 kmod）。
   - **纯 IPv4 路由器连接双栈域名**：客户端按实际解析出的单个拨号目标 IP 动态安装并引用计数回收防 RST 规则（Go 的 `ResolveUDPAddr` 在域名同时存在 A 记录时优先选择 IPv4，并在断连/DDNS 切换时自动清理旧 IP 规则）；若主机仅支持 IPv4 且目标被解析为 IPv6 地址，需确保目标域名仅保留 A 记录或本机已启用 IPv6。
   - **强制杀进程（`kill -9`）**：使用 `kill -9` 会跳过清理逻辑导致防火墙规则残留；请使用 `SIGTERM`（普通 `kill`）或 `SIGINT` 正常停止，必要时通过 `nft list tables` / `iptables -t raw -L OUTPUT` 手动清理残留规则。

5. **抗审查与网络特性说明**
   - FakeTCP 仅做报文封装与状态机伪装，**不做 TCP 重传与流重组**（拥塞控制与丢包恢复仍由 Hysteria 2 的 QUIC BBR/Brutal 负责），因此不会触发传统 TCP-over-TCP 熔断。
   - FakeTCP 主要解决 UDP 限速/丢包/阻断问题；在高强度 DPI 环境下，建议叠加 `obfs`（`salamander` 或 `gecko`）进一步隐藏外层载荷特征。

---

## 5. 与其他 FakeTCP / UDP 伪装方案对比

| 对比维度 | **Hysteria 2 原生 FakeTCP（本方案）** | **Hysteria 1 + FakeTCP** | **Hysteria 2 + UDP + Phantun** | **Hysteria 2 + Mimic** |
| :--- | :--- | :--- | :--- | :--- |
| **底层实现机制** | 内置纯 Go `SOCK_RAW(IPPROTO_TCP)` + 经典 BPF + `nft`/`iptables` 防 RST | 内置 `xtaci/tcpraw`（Raw Socket + `gopacket`） | 外部 Rust 进程 + Linux **TUN** 虚拟网卡 + NAT 转发 | 外部 C/eBPF 程序在内核 **XDP + TC** 原地改写报文 |
| **内核 / 系统门槛** | **极低（Linux 3.2+）**，老旧 Linux 与各版本 OpenWrt 均兼容 | 低（Linux，部分旧平台支持） | 中低（需 `kmod-tun` + NAT 规则，老 OpenWrt 需手动装模块） | **很高**（通常需 Linux 5.x/6.x + 完整 eBPF/BTF/XDP 支持，老系统与多数 OpenWrt 不兼容） |
| **外部依赖** | **无**（单二进制、零 CGO） | 无额外进程（但依赖较重的 `tcpraw`/`gopacket`） | **强依赖**外部 `phantun_client`/`phantun_server` 双进程 | **依赖**外部 `mimic` 二进制（及可选 `mimic-dkms` 内核模块） |
| **核心协议栈** | **Hysteria 2**（HTTP/3 伪装、Brutal/BBR、Salamander/Gecko） | Hysteria 1（已停止维护的旧协议，抗检测弱） | **Hysteria 2**（UDP 经回环进 Phantun） | **Hysteria 2**（UDP 内核态透明改写） |
| **TCP 状态机仿真度** | **高**（伪三次握手、Seq/Ack 字节递进、MSS/SACK/Timestamps/WScale、IPv4/IPv6） | 中（早期实现握手与序列号演进较简单，IPv6 支持弱） | **高**（完整伪三次握手与 Seq/Ack，走独立 TUN 无内核 RST） | **极高**（完整状态机、Keepalive、Padding，无内核 RST） |
| **性能与 CPU 开销** | **中高**（用户态 Raw Socket 收发 + cBPF 过滤，无 GSO；低内存路由器友好） | 中（用户态 Raw Socket + `gopacket` 分配开销偏高） | 中（多一层 UDP 回环 + TUN 内核/用户态拷贝，弱 CPU 路由器开销较明显） | **最高**（内核态 XDP/TC 零拷贝原地改包，吞吐与 CPU 最优） |
| **部署与运维复杂度** | **极低**（改配置 `transport.type: faketcp`，自动管理并清理防 RST 规则） | 低（但通常需手动维护防 RST 规则，且 v1 已淘汰） | **高**（两端各管两个进程 + 手动配置 TUN IP / DNAT / MASQUERADE） | 中（Hysteria 2 可自动拉起，但需单独安装 `mimic` 且易受网卡驱动/XDP 模式影响） |
| **典型适用场景** | **老旧 Linux 主机、OpenWrt 路由器、追求单二进制开箱即用** | 历史遗留环境（不推荐新部署） | 已有 Phantun 复用多个 UDP 协议（如 WireGuard+Hy2）或不想配置防 RST 规则 | **现代 Linux 服务端 + 现代 Linux 客户端、追求极限带宽性能** |

### 选型建议
- **OpenWrt / 老旧 Linux 客户端或服务端**：首选 **本方案（Hysteria 2 原生 FakeTCP）**——门槛最低、单二进制、免装 `kmod-tun` 或 eBPF，且自动适配 `fw3`/`fw4`。
- **两端都是较新 Linux（5.15+ / 6.x）且追求万兆/千兆极限吞吐**：首选 **Hysteria 2 + Mimic**。
- **需要同时把 WireGuard、Hysteria 2 等多种 UDP 服务统一套 FakeTCP 且不介意双进程 + NAT 配置**：可考虑 **Hysteria 2 + UDP + Phantun**。
- **Hysteria 1 + FakeTCP**：协议本身已淘汰，不建议继续使用。
