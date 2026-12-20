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
SKIP_VERIFY=0

# Optional non-interactive config overrides
OPT_PORT=""
OPT_SERVER=""
OPT_PASSWORD=""
OPT_SNI=""
OPT_PIN_SHA256=""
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
  --skip-verify           Skip SHA256 verification for remote downloads (not recommended)
  -y, --yes               Non-interactive mode (accept defaults without prompting)

Optional config flags (for non-interactive install):
  --port <port>           Server listen port (default: 11216)
  --server <host:port>    Client remote server address
  --password <pass>       Auth & Salamander obfuscation password
  --sni <domain>          Client TLS SNI (default: bing.com)
  --pin-sha256 <hex>      Client TLS certificate SHA256 fingerprint for self-signed pinning
  --socks5 <addr:port>    Client SOCKS5 listen address (default: 127.0.0.1:13080)
  --http <addr:port>      Client HTTP listen address (default: 127.0.0.1:13081)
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
            --pin-sha256)
                [ $# -ge 2 ] || die "--pin-sha256 requires a value"
                OPT_PIN_SHA256="$2"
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
            --skip-verify)
                SKIP_VERIFY=1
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
    _pw=""
    if command -v openssl >/dev/null 2>&1; then
        _pw="$(openssl rand -base64 18 2>/dev/null | tr -dc 'A-Za-z0-9' | head -c 16 || true)"
    fi
    if [ -z "$_pw" ] && [ -r /dev/urandom ]; then
        _pw="$(tr -dc 'A-Za-z0-9' </dev/urandom 2>/dev/null | head -c 16 || true)"
    fi
    if [ -z "$_pw" ] && [ -r /proc/sys/kernel/random/uuid ]; then
        _pw="$(tr -d '-' </proc/sys/kernel/random/uuid 2>/dev/null | head -c 16 || true)"
    fi
    [ -n "$_pw" ] || die "Failed to generate a random password (use --password to specify one)"
    printf '%s' "$_pw"
}

yaml_quote() {
    printf '%s\n' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' | tr -d '\n'
}

compute_sha256() {
    _file="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$_file" | awk '{ print $1 }'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$_file" | awk '{ print $1 }'
    elif command -v openssl >/dev/null 2>&1; then
        openssl dgst -sha256 "$_file" | awk '{ print $NF }'
    else
        return 1
    fi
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

        if [ "$SKIP_VERIFY" -eq 0 ]; then
            _sums_tmp="${TMP_DIR}/SHA256SUMS"
            download_file "${_base}/SHA256SUMS" "$_sums_tmp" || die "Failed to download SHA256SUMS for verification (use --skip-verify to bypass)"
            _expected="$(awk -v f="$_asset" '$2 == f || $2 == ("*" f) { print $1; exit }' "$_sums_tmp")"
            [ -n "$_expected" ] || die "SHA256SUMS does not contain an entry for ${_asset}"
            _actual="$(compute_sha256 "$_bin_tmp")" || die "No SHA256 tool found (need sha256sum, shasum, or openssl) to verify ${_asset}"
            if [ "$_expected" != "$_actual" ]; then
                die "SHA256 mismatch for ${_asset}! expected=${_expected} actual=${_actual}"
            fi
            log_info "SHA256 verified: $_actual"
        else
            log_warn "Skipping SHA256 verification (--skip-verify)"
        fi
    fi

    chmod 755 "$_bin_tmp"

    # Refuse to install if the downloaded/local binary cannot execute 'version' cleanly.
    if ! "$_bin_tmp" version >/dev/null 2>&1; then
        die "Binary failed 'version' sanity check on this host (check architecture '${ARCH}' or download integrity)"
    fi

    mkdir -p "$(dirname "$BIN_PATH")"
    if [ -f "$BIN_PATH" ]; then
        cp -f "$BIN_PATH" "${BIN_PATH}.bak"
    fi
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
        (
            umask 077
            openssl req -x509 -nodes -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
                -keyout "$_key" -out "$_cert" \
                -subj "/CN=${_cn}" -days 3650 >/dev/null 2>&1
        )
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

    _pin=""
    if [ -f "$_cert" ] && command -v openssl >/dev/null 2>&1; then
        _pin="$(openssl x509 -in "$_cert" -noout -fingerprint -sha256 2>/dev/null | sed 's/.*=//' || true)"
    fi

    _q_pass="$(yaml_quote "$_pass")"
    _q_cert="$(yaml_quote "$_cert")"
    _q_key="$(yaml_quote "$_key")"

    (
        umask 077
        cat >"$_cfg" <<EOF
listen: ":${_port}"

transport:
  type: faketcp
  faketcp:
    idleTimeout: 120s
    disableFirewall: false

obfs:
  type: salamander
  salamander:
    password: "${_q_pass}"

tls:
  cert: "${_q_cert}"
  key: "${_q_key}"

auth:
  type: password
  password: "${_q_pass}"

# 可选：限速与内置测速（联调完可设 speedTest: false）
bandwidth:
  up: 500 mbps
  down: 500 mbps
speedTest: true
EOF
    )
    chmod 600 "$_cfg"
    log_info "Wrote server config to $_cfg"
    printf '\n'
    log_info "=== Server Summary ==="
    log_info "  Listen TCP port : ${_port} (ensure cloud firewall allows TCP/${_port})"
    log_info "  Credentials     : saved in ${_cfg} (chmod 600)"
    log_info "  TLS SNI         : ${_sni}"
    if [ -n "$_pin" ]; then
        log_info "  TLS Pin SHA256  : ${_pin} (pass --pin-sha256 '${_pin}' to client install)"
    fi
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
    _pin="${OPT_PIN_SHA256:-$(prompt_input "TLS cert SHA256 pin for self-signed server (leave blank for CA verification)" "")}"
    _socks5="${OPT_SOCKS5_LISTEN:-$(prompt_input "SOCKS5 listen address" "127.0.0.1:13080")}"
    _http="${OPT_HTTP_LISTEN:-$(prompt_input "HTTP proxy listen address" "127.0.0.1:13081")}"
    _dis_udp="${OPT_DISABLE_UDP:-$(prompt_input "Disable SOCKS5 UDP (avoids YouTube QUIC stall, true/false)" "true")}"

    case "$_dis_udp" in
        true|TRUE|yes|YES|y|Y|1) _dis_udp="true" ;;
        *) _dis_udp="false" ;;
    esac

    case "$_socks5" in
        127.*|"[::1]":*|localhost:*) ;;
        *) log_warn "SOCKS5 proxy (${_socks5}) listens on non-loopback without auth; ensure firewall restricts access" ;;
    esac
    case "$_http" in
        127.*|"[::1]":*|localhost:*) ;;
        *) log_warn "HTTP proxy (${_http}) listens on non-loopback without auth; ensure firewall restricts access" ;;
    esac

    _q_server="$(yaml_quote "$_server")"
    _q_pass="$(yaml_quote "$_pass")"
    _q_sni="$(yaml_quote "$_sni")"
    _q_socks5="$(yaml_quote "$_socks5")"
    _q_http="$(yaml_quote "$_http")"

    if [ -n "$_pin" ]; then
        _q_pin="$(yaml_quote "$_pin")"
        _tls_block="  sni: \"${_q_sni}\"
  insecure: true
  pinSHA256: \"${_q_pin}\""
    else
        _tls_block="  sni: \"${_q_sni}\"
  insecure: false
  # If server uses a self-signed certificate, set pinSHA256 (or ca) and insecure: true:
  # pinSHA256: \"AA:BB:...\""
    fi

    (
        umask 077
        cat >"$_cfg" <<EOF
server: "${_q_server}"
auth: "${_q_pass}"

transport:
  type: faketcp
  faketcp:
    handshakeTimeout: 5s
    disableFirewall: false

obfs:
  type: salamander
  salamander:
    password: "${_q_pass}"

tls:
${_tls_block}

# 默认不填 bandwidth 以使用内置 BBR（自适应波动链路、避免虚高丢包放大流量）；
# 如需 Brutal，取消下方注释并填写真实测速带宽（切勿远高于实际链路速度）：
# bandwidth:
#   up: 30 mbps
#   down: 50 mbps

fastOpen: true

socks5:
  listen: "${_q_socks5}"
  disableUDP: ${_dis_udp}

http:
  listen: "${_q_http}"
EOF
    )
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
Environment=HYSTERIA_FIREWALL_TAG=svc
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
    procd_set_param env HYSTERIA_FIREWALL_TAG=svc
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

cleanup_iptables_rules_for_port() {
    _bin="$1"
    _flag="$2"
    _port="$3"
    command -v "$_bin" >/dev/null 2>&1 || return 0
    for _tbl in raw filter; do
        "$_bin" -w -t "$_tbl" -S OUTPUT 2>/dev/null | grep -E "($_flag[[:space:]]+${_port}([[:space:]]|$)).*RST.*-j[[:space:]]+DROP" | while IFS= read -r _rule; do
            _del="$(printf '%s' "$_rule" | sed 's/^-A /-D /')"
            # shellcheck disable=SC2086
            "$_bin" -w -t "$_tbl" $_del 2>/dev/null && log_info "Removed leftover ${_bin} (${_tbl}) rule: ${_del}" || true
        done
    done
}

cleanup_leftover_firewall() {
    if command -v nft >/dev/null 2>&1; then
        for _fam in ip ip6; do
            nft list tables "$_fam" 2>/dev/null | awk '{print $3}' | grep '^hysteria_ftcp_svc_' | while IFS= read -r _tbl; do
                [ -n "$_tbl" ] || continue
                nft delete table "$_fam" "$_tbl" 2>/dev/null && log_info "Removed leftover nft table: ${_fam} ${_tbl}" || true
            done
        done
    fi

    if [ -f "${CONF_DIR}/server.yaml" ]; then
        _sport="$(awk -F: '/^listen:/ { gsub(/["'\''[:space:]]/, "", $NF); print $NF; exit }' "${CONF_DIR}/server.yaml" 2>/dev/null || true)"
        case "$_sport" in ""|*[!0-9]*) _sport="" ;; esac
        if [ -n "$_sport" ]; then
            cleanup_iptables_rules_for_port iptables "--sport" "$_sport"
            cleanup_iptables_rules_for_port ip6tables "--sport" "$_sport"
        fi
    fi
    if [ -f "${CONF_DIR}/client.yaml" ]; then
        _cport="$(awk -F: '/^server:/ { gsub(/["'\''[:space:]]/, "", $NF); print $NF; exit }' "${CONF_DIR}/client.yaml" 2>/dev/null || true)"
        case "$_cport" in ""|*[!0-9]*) _cport="" ;; esac
        if [ -n "$_cport" ]; then
            cleanup_iptables_rules_for_port iptables "--dport" "$_cport"
            cleanup_iptables_rules_for_port ip6tables "--dport" "$_cport"
        fi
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

    _restart_ok=1
    case "$PLATFORM" in
        systemd)
            for _role in server client; do
                _svc="hysteria-faketcp-${_role}"
                if systemctl is-active --quiet "$_svc" 2>/dev/null; then
                    log_info "Restarting ${_svc}..."
                    if ! systemctl restart "$_svc"; then
                        _restart_ok=0
                    fi
                fi
            done
            ;;
        openwrt)
            if [ -x /etc/init.d/hysteria-faketcp ]; then
                log_info "Restarting OpenWrt service hysteria-faketcp..."
                if ! /etc/init.d/hysteria-faketcp restart; then
                    _restart_ok=0
                fi
            fi
            ;;
    esac

    if [ "$_restart_ok" -eq 0 ] && [ -f "${BIN_PATH}.bak" ]; then
        log_warn "Service restart failed after upgrade; rolling back binary to ${BIN_PATH}.bak"
        mv -f "${BIN_PATH}.bak" "$BIN_PATH"
        case "$PLATFORM" in
            systemd)
                for _role in server client; do
                    _svc="hysteria-faketcp-${_role}"
                    systemctl is-enabled --quiet "$_svc" 2>/dev/null && systemctl restart "$_svc" || true
                done
                ;;
            openwrt)
                [ -x /etc/init.d/hysteria-faketcp ] && /etc/init.d/hysteria-faketcp restart || true
                ;;
        esac
        die "Upgrade failed during service restart; rolled back to previous binary"
    fi

    rm -f "${BIN_PATH}.bak"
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

    printf '\n--- Active FakeTCP Anti-RST Rules ---\n'
    _found_fw=0
    if command -v nft >/dev/null 2>&1; then
        _nft_out="$(nft list tables 2>/dev/null | grep 'hysteria_ftcp_' || true)"
        if [ -n "$_nft_out" ]; then
            printf '%s\n' "$_nft_out"
            _found_fw=1
        fi
    fi
    if command -v iptables >/dev/null 2>&1; then
        _ipt4_out="$({ iptables -t raw -S OUTPUT 2>/dev/null; iptables -t filter -S OUTPUT 2>/dev/null; } | grep -i rst || true)"
        if [ -n "$_ipt4_out" ]; then
            printf '[iptables]\n%s\n' "$_ipt4_out"
            _found_fw=1
        fi
    fi
    if command -v ip6tables >/dev/null 2>&1; then
        _ipt6_out="$({ ip6tables -t raw -S OUTPUT 2>/dev/null; ip6tables -t filter -S OUTPUT 2>/dev/null; } | grep -i rst || true)"
        if [ -n "$_ipt6_out" ]; then
            printf '[ip6tables]\n%s\n' "$_ipt6_out"
            _found_fw=1
        fi
    fi
    if [ "$_found_fw" -eq 0 ]; then
        printf '(none)\n'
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
