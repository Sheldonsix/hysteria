#!/bin/sh
# One-click installer / upgrader / uninstaller for Hysteria 2 Native FakeTCP
# Supports standard Linux (systemd) and OpenWrt (procd / BusyBox ash).
#
# Quick usage:
#   curl -fsSL https://raw.githubusercontent.com/Sheldonsix/hysteria/master/scripts/install_faketcp.sh | sh
#   sh install_faketcp.sh install --mode server
#   sh install_faketcp.sh install --mode client
#   sh install_faketcp.sh upgrade
#   sh install_faketcp.sh uninstall [--purge]
#   sh install_faketcp.sh status

set -eu

DEFAULT_REPO="Sheldonsix/hysteria"
REPO="$DEFAULT_REPO"
VERSION="latest"
MIRROR=""
LOCAL_BINARY=""
ARCH_OVERRIDE=""
ACTION="install"
MODE=""
FORCE_CONFIG=0
PURGE=0
NON_INTERACTIVE=0

# Optional non-interactive config overrides
OPT_PORT=""
OPT_SERVER=""
OPT_PASSWORD=""
OPT_SNI=""
OPT_SOCKS5_LISTEN=""
OPT_HTTP_LISTEN=""
OPT_DISABLE_UDP=""
OPT_BBR=""

CONF_DIR="/etc/hysteria-faketcp"
TMP_DIR=""

log_info() {
    printf '[INFO] %s\n' "$*"
}

log_warn() {
    printf '[WARN] %s\n' "$*" >&2
}

log_err() {
    printf '[ERROR] %s\n' "$*" >&2
}

die() {
    log_err "$*"
    exit 1
}

cleanup_tmp() {
    if [ -n "$TMP_DIR" ] && [ -d "$TMP_DIR" ]; then
        rm -rf "$TMP_DIR"
    fi
}

trap cleanup_tmp EXIT INT TERM

usage() {
    cat <<EOF
Hysteria 2 FakeTCP Installer (Linux systemd / OpenWrt procd)

Usage:
  sh install_faketcp.sh [command] [options]

Commands:
  install       Install binary, service, and config (default)
  upgrade       Upgrade binary in-place and restart active service(s)
  uninstall     Stop/remove service(s), binary, and leftover anti-RST rules
  status        Show installed version, service status, and anti-RST rules
  help          Show this help message

Options:
  --mode <server|client>  Role to install (prompted if omitted in interactive mode)
  --repo <owner/repo>     GitHub repo for releases (default: ${DEFAULT_REPO})
  --version <tag|latest>  Release tag (e.g. faketcp-v0.1.0, default: latest)
  --mirror <prefix>       Optional download mirror prefix (e.g. https://ghfast.top/)
  --binary <path>         Install from a local binary file instead of downloading
  --arch <arch>           Override detected arch (amd64, arm64, armv7, mipsle-sf, ...)
  --force-config          Overwrite existing config file during install
  --purge                 Also remove ${CONF_DIR} during uninstall
  -y, --yes               Non-interactive mode (accept defaults without prompting)

Optional config flags (for non-interactive install):
  --port <port>           Server listen port (default: 11216)
  --server <host:port>    Client remote server address
  --password <pass>       Auth & Salamander obfuscation password
  --sni <domain>          Client TLS SNI (default: bing.com)
  --socks5 <addr:port>    Client SOCKS5 listen address (default: 0.0.0.0:13080)
  --http <addr:port>      Client HTTP listen address (default: 0.0.0.0:13081)
  --disable-udp <bool>    Client socks5.disableUDP (true/false, default: true)

Examples:
  sh install_faketcp.sh install --mode server
  sh install_faketcp.sh install --mode client --mirror https://ghfast.top/
  sh install_faketcp.sh install --mode client --binary ./hysteria-linux-arm64
  sh install_faketcp.sh upgrade
  sh install_faketcp.sh uninstall --purge
EOF
}

parse_args() {
    if [ $# -gt 0 ]; then
        case "$1" in
            install|upgrade|uninstall|status|help)
                ACTION="$1"
                shift
                ;;
            -h|--help)
                ACTION="help"
                shift
                ;;
        esac
    fi

    while [ $# -gt 0 ]; do
        case "$1" in
            --mode)
                [ $# -ge 2 ] || die "--mode requires a value"
                MODE="$2"
                shift 2
                ;;
            --repo)
                [ $# -ge 2 ] || die "--repo requires a value"
                REPO="$2"
                shift 2
                ;;
            --version)
                [ $# -ge 2 ] || die "--version requires a value"
                VERSION="$2"
                shift 2
                ;;
            --mirror)
                [ $# -ge 2 ] || die "--mirror requires a value"
                MIRROR="$2"
                shift 2
                ;;
            --binary)
                [ $# -ge 2 ] || die "--binary requires a value"
                LOCAL_BINARY="$2"
                shift 2
                ;;
            --arch)
                [ $# -ge 2 ] || die "--arch requires a value"
                ARCH_OVERRIDE="$2"
                shift 2
                ;;
            --port)
                [ $# -ge 2 ] || die "--port requires a value"
                OPT_PORT="$2"
                shift 2
                ;;
            --server)
                [ $# -ge 2 ] || die "--server requires a value"
                OPT_SERVER="$2"
                shift 2
                ;;
            --password)
                [ $# -ge 2 ] || die "--password requires a value"
                OPT_PASSWORD="$2"
                shift 2
                ;;
            --sni)
                [ $# -ge 2 ] || die "--sni requires a value"
                OPT_SNI="$2"
                shift 2
                ;;
            --socks5)
                [ $# -ge 2 ] || die "--socks5 requires a value"
                OPT_SOCKS5_LISTEN="$2"
                shift 2
                ;;
            --http)
                [ $# -ge 2 ] || die "--http requires a value"
                OPT_HTTP_LISTEN="$2"
                shift 2
                ;;
            --disable-udp)
                [ $# -ge 2 ] || die "--disable-udp requires a value"
                OPT_DISABLE_UDP="$2"
                shift 2
                ;;
            --force-config)
                FORCE_CONFIG=1
                shift
                ;;
            --purge)
                PURGE=1
                shift
                ;;
            -y|--yes)
                NON_INTERACTIVE=1
                shift
                ;;
            -h|--help)
                ACTION="help"
                shift
                ;;
            *)
                die "Unknown argument: $1 (use --help for usage)"
                ;;
        esac
    done
}

require_root() {
    if [ "$(id -u)" -ne 0 ]; then
        die "Please run this script as root (e.g. sudo sh $0 ...)"
    fi
}

detect_platform() {
    OS="$(uname -s)"
    if [ "$OS" != "Linux" ]; then
        die "Unsupported OS: $OS (FakeTCP only supports Linux / OpenWrt)"
    fi

    if [ -f /etc/openwrt_release ] || [ -x /sbin/procd ]; then
        PLATFORM="openwrt"
        BIN_PATH="/usr/bin/hysteria-faketcp"
    elif command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
        PLATFORM="systemd"
        BIN_PATH="/usr/local/bin/hysteria-faketcp"
    elif command -v systemctl >/dev/null 2>&1; then
        PLATFORM="systemd"
        BIN_PATH="/usr/local/bin/hysteria-faketcp"
    else
        PLATFORM="linux-generic"
        BIN_PATH="/usr/local/bin/hysteria-faketcp"
    fi
}

detect_arch() {
    if [ -n "$ARCH_OVERRIDE" ]; then
        ARCH="$ARCH_OVERRIDE"
        return
    fi

    RAW_ARCH="$(uname -m)"
    case "$RAW_ARCH" in
        x86_64|amd64)
            ARCH="amd64"
            ;;
        aarch64|arm64)
            ARCH="arm64"
            ;;
        armv7l|armv7*|armhf)
            ARCH="armv7"
            ;;
        armv6l|armv6*)
            ARCH="armv6"
            ;;
        armv5*)
            ARCH="armv5"
            ;;
        i386|i486|i586|i686)
            ARCH="386"
            ;;
        mipsel|mipsle)
            ARCH="mipsle-sf"
            ;;
        mips)
            ARCH="mips-sf"
            ;;
        riscv64)
            ARCH="riscv64"
            ;;
        *)
            die "Unsupported architecture: $RAW_ARCH (override with --arch)"
            ;;
    esac
}

can_prompt() {
    [ "$NON_INTERACTIVE" -eq 0 ] && [ -r /dev/tty ]
}

prompt_input() {
    _prompt="$1"
    _default="$2"
    _result=""

    if can_prompt; then
        if [ -n "$_default" ]; then
            printf '%s [%s]: ' "$_prompt" "$_default" >/dev/tty
        else
            printf '%s: ' "$_prompt" >/dev/tty
        fi
        IFS= read -r _result </dev/tty || _result=""
    fi

    if [ -z "$_result" ]; then
        _result="$_default"
    fi
    printf '%s' "$_result"
}

gen_random_password() {
    if command -v openssl >/dev/null 2>&1; then
        openssl rand -base64 18 2>/dev/null | tr -dc 'A-Za-z0-9' | head -c 16
        return
    fi
    if [ -r /dev/urandom ]; then
        tr -dc 'A-Za-z0-9' </dev/urandom 2>/dev/null | head -c 16 || true
        return
    fi
    printf 'Hy2FakeTCP%s' "$(date +%s)"
}

download_file() {
    _url="$1"
    _out="$2"

    if [ -n "$MIRROR" ]; then
        case "$MIRROR" in
            */) _full_url="${MIRROR}${_url}" ;;
            *)  _full_url="${MIRROR}/${_url}" ;;
        esac
    else
        _full_url="$_url"
    fi

    log_info "Downloading $_full_url"
    if command -v curl >/dev/null 2>&1; then
        curl -fL --retry 3 --connect-timeout 15 -o "$_out" "$_full_url"
    elif command -v wget >/dev/null 2>&1; then
        wget -O "$_out" "$_full_url"
    elif command -v uclient-fetch >/dev/null 2>&1; then
        uclient-fetch -O "$_out" "$_full_url"
    else
        die "No download tool found (need curl, wget, or uclient-fetch)"
    fi
}

install_binary() {
    TMP_DIR="$(mktemp -d)"
    _asset="hysteria-linux-${ARCH}"
    _bin_tmp="${TMP_DIR}/${_asset}"

    if [ -n "$LOCAL_BINARY" ]; then
        [ -f "$LOCAL_BINARY" ] || die "Local binary not found: $LOCAL_BINARY"
        log_info "Using local binary: $LOCAL_BINARY"
        cp "$LOCAL_BINARY" "$_bin_tmp"
    else
        if [ "$VERSION" = "latest" ]; then
            _base="https://github.com/${REPO}/releases/latest/download"
        else
            _base="https://github.com/${REPO}/releases/download/${VERSION}"
        fi

        download_file "${_base}/${_asset}" "$_bin_tmp" || die "Failed to download ${_asset} from ${REPO} (version: ${VERSION})"

        # Verify SHA256 if sha256sum and SHA256SUMS are available
        if command -v sha256sum >/dev/null 2>&1; then
            _sums_tmp="${TMP_DIR}/SHA256SUMS"
            if download_file "${_base}/SHA256SUMS" "$_sums_tmp" 2>/dev/null; then
                _expected="$(awk -v f="$_asset" '$2 == f || $2 == ("*" f) { print $1; exit }' "$_sums_tmp")"
                if [ -n "$_expected" ]; then
                    _actual="$(sha256sum "$_bin_tmp" | awk '{ print $1 }')"
                    if [ "$_expected" != "$_actual" ]; then
                        die "SHA256 mismatch for ${_asset}! expected=${_expected} actual=${_actual}"
                    fi
                    log_info "SHA256 verified: $_actual"
                fi
            else
                log_warn "Could not download SHA256SUMS; skipping checksum verification"
            fi
        fi
    fi

    chmod 755 "$_bin_tmp"

    # Quick sanity check that binary is executable on this arch
    if ! "$_bin_tmp" version >/dev/null 2>&1; then
        log_warn "Binary failed 'version' check on this host (check architecture: ${ARCH})"
    fi

    mkdir -p "$(dirname "$BIN_PATH")"
    # Atomic replace via temp file in destination directory
    _dest_tmp="${BIN_PATH}.tmp.$$"
    cp "$_bin_tmp" "$_dest_tmp"
    chmod 755 "$_dest_tmp"
    mv -f "$_dest_tmp" "$BIN_PATH"
    log_info "Installed binary to $BIN_PATH"
}

generate_self_signed_cert() {
    _cert="$1"
    _key="$2"
    _cn="$3"

    if [ -f "$_cert" ] && [ -f "$_key" ]; then
        log_info "Reusing existing TLS certificate: $_cert"
        return 0
    fi

    if command -v openssl >/dev/null 2>&1; then
        log_info "Generating self-signed ECDSA TLS certificate (CN=${_cn})..."
        openssl req -x509 -nodes -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
            -keyout "$_key" -out "$_cert" \
            -subj "/CN=${_cn}" -days 3650 >/dev/null 2>&1
        chmod 600 "$_key"
        chmod 644 "$_cert"
        return 0
    fi

    log_warn "openssl not found; please place your TLS cert/key at $_cert and $_key manually"
    return 1
}

write_server_config() {
    mkdir -p "$CONF_DIR"
    _cfg="${CONF_DIR}/server.yaml"

    if [ -f "$_cfg" ] && [ "$FORCE_CONFIG" -eq 0 ]; then
        log_info "Keeping existing server config: $_cfg (use --force-config to overwrite)"
        return
    fi

    _port="${OPT_PORT:-$(prompt_input "Server FakeTCP listen port" "11216")}"
    _default_pw="$(gen_random_password)"
    _pass="${OPT_PASSWORD:-$(prompt_input "Auth & Salamander password" "$_default_pw")}"
    _sni="${OPT_SNI:-$(prompt_input "Self-signed cert CN / SNI" "bing.com")}"

    _cert="${CONF_DIR}/cert.crt"
    _key="${CONF_DIR}/private.key"
    generate_self_signed_cert "$_cert" "$_key" "$_sni" || true

    cat >"$_cfg" <<EOF
listen: :${_port}

transport:
  type: faketcp
  faketcp:
    idleTimeout: 120s
    disableFirewall: false

obfs:
  type: salamander
  salamander:
    password: "${_pass}"

tls:
  cert: ${_cert}
  key: ${_key}

auth:
  type: password
  password: "${_pass}"

# 可选：限速与内置测速（联调完可设 speedTest: false）
bandwidth:
  up: 500 mbps
  down: 500 mbps
speedTest: true
EOF
    chmod 600 "$_cfg"
    log_info "Wrote server config to $_cfg"
    printf '\n'
    log_info "=== Server Summary ==="
    log_info "  Listen TCP port : ${_port} (ensure cloud firewall allows TCP/${_port})"
    log_info "  Password        : ${_pass}"
    log_info "  TLS SNI         : ${_sni} (client should use insecure: true for self-signed cert)"
    printf '\n'
}

write_client_config() {
    mkdir -p "$CONF_DIR"
    _cfg="${CONF_DIR}/client.yaml"

    if [ -f "$_cfg" ] && [ "$FORCE_CONFIG" -eq 0 ]; then
        log_info "Keeping existing client config: $_cfg (use --force-config to overwrite)"
        return
    fi

    _server="${OPT_SERVER:-$(prompt_input "Server address (host:port)" "your.server.com:11216")}"
    _pass="${OPT_PASSWORD:-$(prompt_input "Auth & Salamander password" "change-me-password")}"
    _sni="${OPT_SNI:-$(prompt_input "TLS SNI" "bing.com")}"
    _socks5="${OPT_SOCKS5_LISTEN:-$(prompt_input "SOCKS5 listen address" "0.0.0.0:13080")}"
    _http="${OPT_HTTP_LISTEN:-$(prompt_input "HTTP proxy listen address" "0.0.0.0:13081")}"
    _dis_udp="${OPT_DISABLE_UDP:-$(prompt_input "Disable SOCKS5 UDP (avoids YouTube QUIC stall, true/false)" "true")}"

    case "$_dis_udp" in
        true|TRUE|yes|YES|y|Y|1) _dis_udp="true" ;;
        *) _dis_udp="false" ;;
    esac

    cat >"$_cfg" <<EOF
server: ${_server}
auth: "${_pass}"

transport:
  type: faketcp
  faketcp:
    handshakeTimeout: 5s
    disableFirewall: false

obfs:
  type: salamander
  salamander:
    password: "${_pass}"

tls:
  sni: ${_sni}
  insecure: true

# 默认不填 bandwidth 以使用内置 BBR（自适应波动链路、避免虚高丢包放大流量）；
# 如需 Brutal，取消下方注释并填写真实测速带宽（切勿远高于实际链路速度）：
# bandwidth:
#   up: 30 mbps
#   down: 50 mbps

fastOpen: true

socks5:
  listen: ${_socks5}
  disableUDP: ${_dis_udp}

http:
  listen: ${_http}
EOF
    chmod 600 "$_cfg"
    log_info "Wrote client config to $_cfg"
}

install_systemd_service() {
    _role="$1"
    _svc="hysteria-faketcp-${_role}"
    _unit="/etc/systemd/system/${_svc}.service"
    _cfg="${CONF_DIR}/${_role}.yaml"

    cat >"$_unit" <<EOF
[Unit]
Description=Hysteria 2 FakeTCP (${_role})
Documentation=https://github.com/${REPO}
After=network-online.target nss-lookup.target
Wants=network-online.target

[Service]
Type=simple
User=root
ExecStart=${BIN_PATH} ${_role} -c ${_cfg}
Restart=on-failure
RestartSec=5
KillSignal=SIGTERM
TimeoutStopSec=15
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF

    systemctl daemon-reload
    systemctl enable "$_svc"
    systemctl restart "$_svc"
    log_info "Systemd service ${_svc} enabled and started"
}

install_openwrt_service() {
    _role="$1"
    _init="/etc/init.d/hysteria-faketcp"
    _meta="${CONF_DIR}/openwrt.conf"

    mkdir -p "$CONF_DIR"
    cat >"$_meta" <<EOF
MODE="${_role}"
CONFIG="${CONF_DIR}/${_role}.yaml"
EOF

    cat >"$_init" <<'EOF'
#!/bin/sh /etc/rc.common

START=99
STOP=15
USE_PROCD=1

PROG="/usr/bin/hysteria-faketcp"
META="/etc/hysteria-faketcp/openwrt.conf"

start_service() {
    MODE="client"
    CONFIG="/etc/hysteria-faketcp/client.yaml"
    [ -f "$META" ] && . "$META"

    [ -x "$PROG" ] || return 1
    [ -f "$CONFIG" ] || return 1

    procd_open_instance
    procd_set_param command "$PROG" "$MODE" -c "$CONFIG"
    procd_set_param file "$CONFIG"
    procd_set_param respawn 3600 5 5
    procd_set_param term_timeout 15
    procd_set_param stdout 1
    procd_set_param stderr 1
    procd_set_param limits nofile="65535 65535"
    procd_close_instance
}

reload_service() {
    stop
    start
}
EOF
    chmod 755 "$_init"
    "$_init" enable
    "$_init" restart
    log_info "OpenWrt procd service hysteria-faketcp (${_role}) enabled and started"
}

cleanup_leftover_firewall() {
    if command -v nft >/dev/null 2>&1; then
        for _fam in ip ip6; do
            nft list tables "$_fam" 2>/dev/null | awk '{print $3}' | grep '^hysteria_ftcp_' | while IFS= read -r _tbl; do
                [ -n "$_tbl" ] || continue
                nft delete table "$_fam" "$_tbl" 2>/dev/null && log_info "Removed leftover nft table: ${_fam} ${_tbl}" || true
            done
        done
    fi
}

do_install() {
    if [ -z "$MODE" ]; then
        if [ "$PLATFORM" = "openwrt" ]; then
            MODE="$(prompt_input "Select install mode (client/server)" "client")"
        else
            MODE="$(prompt_input "Select install mode (server/client)" "server")"
        fi
    fi

    case "$MODE" in
        server|client) ;;
        *) die "Invalid --mode: $MODE (must be 'server' or 'client')" ;;
    esac

    log_info "Platform: ${PLATFORM}, Arch: ${ARCH}, Mode: ${MODE}"
    install_binary

    if [ "$MODE" = "server" ]; then
        write_server_config
    else
        write_client_config
    fi

    case "$PLATFORM" in
        systemd)
            install_systemd_service "$MODE"
            log_info "Check logs: journalctl -u hysteria-faketcp-${MODE} -f"
            ;;
        openwrt)
            install_openwrt_service "$MODE"
            log_info "Check logs: logread -e hysteria-faketcp"
            ;;
        *)
            log_warn "No systemd or OpenWrt procd detected; binary and config are ready:"
            log_info "Run manually: ${BIN_PATH} ${MODE} -c ${CONF_DIR}/${MODE}.yaml"
            ;;
    esac
}

do_upgrade() {
    log_info "Upgrading binary on ${PLATFORM} (${ARCH})..."
    install_binary

    case "$PLATFORM" in
        systemd)
            for _role in server client; do
                _svc="hysteria-faketcp-${_role}"
                if systemctl is-active --quiet "$_svc" 2>/dev/null; then
                    log_info "Restarting ${_svc}..."
                    systemctl restart "$_svc"
                fi
            done
            ;;
        openwrt)
            if [ -x /etc/init.d/hysteria-faketcp ]; then
                log_info "Restarting OpenWrt service hysteria-faketcp..."
                /etc/init.d/hysteria-faketcp restart
            fi
            ;;
    esac

    log_info "Upgrade complete!"
    "$BIN_PATH" version 2>/dev/null || true
}

do_uninstall() {
    case "$PLATFORM" in
        systemd)
            for _role in server client; do
                _svc="hysteria-faketcp-${_role}"
                _unit="/etc/systemd/system/${_svc}.service"
                if [ -f "$_unit" ] || systemctl list-unit-files "${_svc}.service" >/dev/null 2>&1; then
                    systemctl stop "$_svc" 2>/dev/null || true
                    systemctl disable "$_svc" 2>/dev/null || true
                    rm -f "$_unit"
                    log_info "Removed systemd service ${_svc}"
                fi
            done
            systemctl daemon-reload 2>/dev/null || true
            ;;
        openwrt)
            if [ -x /etc/init.d/hysteria-faketcp ]; then
                /etc/init.d/hysteria-faketcp stop 2>/dev/null || true
                /etc/init.d/hysteria-faketcp disable 2>/dev/null || true
                rm -f /etc/init.d/hysteria-faketcp
                log_info "Removed OpenWrt service hysteria-faketcp"
            fi
            ;;
    esac

    if [ -f "$BIN_PATH" ]; then
        rm -f "$BIN_PATH"
        log_info "Removed binary $BIN_PATH"
    fi

    cleanup_leftover_firewall

    if [ "$PURGE" -eq 1 ]; then
        rm -rf "$CONF_DIR"
        log_info "Purged config directory $CONF_DIR"
    elif [ -d "$CONF_DIR" ]; then
        log_info "Config directory preserved at $CONF_DIR (use --purge to remove)"
    fi

    log_info "Uninstall complete!"
}

do_status() {
    printf 'Platform : %s\n' "$PLATFORM"
    printf 'Arch     : %s\n' "$ARCH"
    printf 'Binary   : %s\n' "$BIN_PATH"
    if [ -x "$BIN_PATH" ]; then
        "$BIN_PATH" version 2>/dev/null | grep -E '^(Version|BuildDate|CommitHash|Platform|Architecture):' || true
    else
        printf 'Status   : not installed\n'
    fi

    printf '\n--- Service Status ---\n'
    case "$PLATFORM" in
        systemd)
            for _role in server client; do
                _svc="hysteria-faketcp-${_role}"
                if [ -f "/etc/systemd/system/${_svc}.service" ]; then
                    printf '%s: %s\n' "$_svc" "$(systemctl is-active "$_svc" 2>/dev/null || true)"
                fi
            done
            ;;
        openwrt)
            if [ -x /etc/init.d/hysteria-faketcp ]; then
                /etc/init.d/hysteria-faketcp status 2>/dev/null || pgrep -af hysteria-faketcp || printf 'stopped\n'
            else
                printf 'OpenWrt init script not installed\n'
            fi
            ;;
    esac

    printf '\n--- Active FakeTCP Anti-RST Tables ---\n'
    if command -v nft >/dev/null 2>&1; then
        nft list tables 2>/dev/null | grep 'hysteria_ftcp_' || printf '(none)\n'
    elif command -v iptables >/dev/null 2>&1; then
        iptables -t raw -S OUTPUT 2>/dev/null | grep -i rst || iptables -t filter -S OUTPUT 2>/dev/null | grep -i rst || printf '(none)\n'
    else
        printf '(no nft/iptables found)\n'
    fi
}

main() {
    parse_args "$@"

    if [ "$ACTION" = "help" ]; then
        usage
        exit 0
    fi

    detect_platform
    detect_arch

    case "$ACTION" in
        install)
            require_root
            do_install
            ;;
        upgrade)
            require_root
            do_upgrade
            ;;
        uninstall)
            require_root
            do_uninstall
            ;;
        status)
            do_status
            ;;
        *)
            die "Unknown action: $ACTION"
            ;;
    esac
}

main "$@"
