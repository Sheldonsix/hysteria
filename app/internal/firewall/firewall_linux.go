//go:build linux

package firewall

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	eUtils "github.com/apernet/hysteria/extras/v2/utils"
)

const (
	firewallBackendEnv = "HYSTERIA_FIREWALL_BACKEND"
	firewallTagEnv     = "HYSTERIA_FIREWALL_TAG"
	firewallCmdTimeout = 15 * time.Second
)

type osCommandRunner struct{}

func (osCommandRunner) LookPath(file string) (string, error) {
	return exec.LookPath(file)
}

func (osCommandRunner) Run(name string, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), firewallCmdTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %v: %w: %s", name, args, err, string(out))
	}
	return nil
}

type closerFuncs struct {
	mu   sync.Mutex
	fns  []func() error
	once sync.Once
	err  error
}

func (c *closerFuncs) add(fn func() error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.fns = append(c.fns, fn)
}

func (c *closerFuncs) Close() error {
	c.once.Do(func() {
		c.mu.Lock()
		fns := c.fns
		c.fns = nil
		c.mu.Unlock()
		var errs []error
		for i := len(fns) - 1; i >= 0; i-- {
			if err := fns[i](); err != nil {
				errs = append(errs, err)
			}
		}
		c.err = errors.Join(errs...)
	})
	return c.err
}

func SetupUDPPortRedirect(listenAddr *net.UDPAddr, ports eUtils.PortUnion) (*closerFuncs, error) {
	cleanup, err := setupUDPPortRedirectWithRunner(osCommandRunner{}, listenAddr, ports)
	if err != nil {
		return nil, err
	}
	return cleanup, nil
}

func setupUDPPortRedirectWithRunner(r commandRunner, listenAddr *net.UDPAddr, ports eUtils.PortUnion) (*closerFuncs, error) {
	redirects := redirectPortUnion(ports)
	if len(redirects) == 0 {
		return nil, nil
	}
	switch strings.ToLower(os.Getenv(firewallBackendEnv)) {
	case "nftables", "nft":
		return setupNFTablesRedirect(r, listenAddr, ports, redirects)
	case "iptables", "ipt":
		return setupIPTablesRedirect(r, listenAddr, ports, redirects)
	default:
		// Auto-detect: prefer nftables, fall back to iptables.
		if _, err := r.LookPath("nft"); err == nil {
			return setupNFTablesRedirect(r, listenAddr, ports, redirects)
		}
		return setupIPTablesRedirect(r, listenAddr, ports, redirects)
	}
}

func setupNFTablesRedirect(r commandRunner, listenAddr *net.UDPAddr, ports, redirects eUtils.PortUnion) (*closerFuncs, error) {
	families := nftFamiliesForAddr(listenAddr)
	cleanup := &closerFuncs{}
	nft := func(args ...string) error {
		return r.Run("nft", args...)
	}
	for _, family := range families {
		hash := shortHash("nft|" + family + "|" + hashInput(listenAddr, ports))
		tableName := "hysteria_" + hash
		if err := nft("add", "table", family, tableName); err != nil {
			_ = cleanup.Close()
			return nil, err
		}
		cleanup.add(func() error { return nft("delete", "table", family, tableName) })
		for _, chainArgs := range [][]string{
			{"add", "chain", family, tableName, "prerouting", "{", "type", "nat", "hook", "prerouting", "priority", "-100;", "policy", "accept;", "}"},
			{"add", "chain", family, tableName, "output", "{", "type", "nat", "hook", "output", "priority", "-100;", "policy", "accept;", "}"},
		} {
			if err := nft(chainArgs...); err != nil {
				_ = cleanup.Close()
				return nil, err
			}
		}
		for _, chain := range []string{"prerouting", "output"} {
			for _, portRange := range redirects {
				args := []string{"add", "rule", family, tableName, chain}
				if match := nftDestinationMatch(family, listenAddr); match != nil {
					args = append(args, match...)
				}
				if family == "ip6" && listenAddr.IP != nil && !listenAddr.IP.IsUnspecified() {
					args = append(args, "udp", "dport", nftPortExpr(portRange), "dnat", "to",
						fmt.Sprintf("[%s]:%d", listenAddr.IP.String(), ports[0].Start))
				} else {
					args = append(args, "udp", "dport", nftPortExpr(portRange), "redirect", "to",
						fmt.Sprintf(":%d", ports[0].Start))
				}
				if err := nft(args...); err != nil {
					_ = cleanup.Close()
					return nil, err
				}
			}
		}
	}
	return cleanup, nil
}

func setupIPTablesRedirect(r commandRunner, listenAddr *net.UDPAddr, ports, redirects eUtils.PortUnion) (*closerFuncs, error) {
	bins, err := iptablesBinariesForAddr(r, listenAddr)
	if err != nil {
		return nil, err
	}
	cleanup := &closerFuncs{}
	for _, bin := range bins {
		ipt := func(args ...string) error {
			return r.Run(bin, append([]string{"-w"}, args...)...)
		}
		hash := shortHash(bin + "|" + hashInput(listenAddr, ports))
		chainName := "HYSTERIA-PR-" + hash
		if err := ipt("-t", "nat", "-N", chainName); err != nil {
			_ = cleanup.Close()
			return nil, err
		}
		cleanup.add(func() error {
			return errors.Join(
				ipt("-t", "nat", "-F", chainName),
				ipt("-t", "nat", "-X", chainName),
			)
		})
		var targetArgs []string
		if bin == "ip6tables" && listenAddr.IP != nil && !listenAddr.IP.IsUnspecified() {
			targetArgs = []string{
				"-t", "nat", "-A", chainName, "-p", "udp", "-j", "DNAT",
				"--to-destination", fmt.Sprintf("[%s]:%d", listenAddr.IP.String(), ports[0].Start),
			}
		} else {
			targetArgs = []string{
				"-t", "nat", "-A", chainName, "-p", "udp", "-j", "REDIRECT",
				"--to-ports", fmt.Sprintf("%d", ports[0].Start),
			}
		}
		if err := ipt(targetArgs...); err != nil {
			_ = cleanup.Close()
			return nil, err
		}
		for _, baseChain := range []string{"PREROUTING", "OUTPUT"} {
			for _, portRange := range redirects {
				args := []string{"-t", "nat", "-A", baseChain}
				if match := iptablesDestinationMatch(listenAddr); match != nil {
					args = append(args, match...)
				}
				args = append(args, "-p", "udp", "--dport", iptablesPortExpr(portRange), "-j", chainName)
				if err := ipt(args...); err != nil {
					_ = cleanup.Close()
					return nil, err
				}
				deleteArgs := append([]string{"-t", "nat", "-D", baseChain}, args[4:]...)
				cleanup.add(func() error { return ipt(deleteArgs...) })
			}
		}
	}
	return cleanup, nil
}

func nftFamiliesForAddr(addr *net.UDPAddr) []string {
	if addr.IP == nil || addr.IP.IsUnspecified() {
		return []string{"ip", "ip6"}
	}
	if addr.IP.To4() != nil {
		return []string{"ip"}
	}
	return []string{"ip6"}
}

func nftDestinationMatch(family string, addr *net.UDPAddr) []string {
	if addr.IP == nil || addr.IP.IsUnspecified() {
		// A wildcard bind listens on this host's addresses, not every destination.
		// In particular, OUTPUT must not redirect connections to remote servers.
		return []string{"fib", "daddr", "type", "local"}
	}
	if family == "ip6" {
		return []string{"ip6", "daddr", addr.IP.String()}
	}
	return []string{"ip", "daddr", addr.IP.String()}
}

func nftPortExpr(portRange eUtils.PortRange) string {
	if portRange.Start == portRange.End {
		return fmt.Sprintf("%d", portRange.Start)
	}
	return fmt.Sprintf("%d-%d", portRange.Start, portRange.End)
}

func iptablesBinariesForAddr(r commandRunner, addr *net.UDPAddr) ([]string, error) {
	if addr.IP == nil || addr.IP.IsUnspecified() {
		if _, err := r.LookPath("iptables"); err != nil {
			return nil, err
		}
		if _, err := r.LookPath("ip6tables"); err != nil {
			return nil, err
		}
		return []string{"iptables", "ip6tables"}, nil
	}
	if addr.IP.To4() != nil {
		if _, err := r.LookPath("iptables"); err != nil {
			return nil, err
		}
		return []string{"iptables"}, nil
	}
	if _, err := r.LookPath("ip6tables"); err != nil {
		return nil, err
	}
	return []string{"ip6tables"}, nil
}

func iptablesDestinationMatch(addr *net.UDPAddr) []string {
	if addr.IP == nil || addr.IP.IsUnspecified() {
		return []string{"-m", "addrtype", "--dst-type", "LOCAL"}
	}
	return []string{"-d", addr.IP.String()}
}

func iptablesPortExpr(portRange eUtils.PortRange) string {
	if portRange.Start == portRange.End {
		return fmt.Sprintf("%d", portRange.Start)
	}
	return fmt.Sprintf("%d:%d", portRange.Start, portRange.End)
}

func shortHash(input string) string {
	sum := sha256.Sum256([]byte(input))
	return hex.EncodeToString(sum[:])[:8]
}

func randomHexSuffix() string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// SetupFakeTCPBlockRST installs outbound kernel TCP RST suppression rules so the
// Linux TCP stack does not tear down FakeTCP sessions. Returns an idempotent
// io.Closer that removes all installed rules.
func SetupFakeTCPBlockRST(rule FakeTCPRSTRule) (io.Closer, error) {
	cleanup, err := setupFakeTCPBlockRSTWithRunner(osCommandRunner{}, rule)
	if err != nil {
		return nil, err
	}
	return cleanup, nil
}

func splitFakeTCPIPs(ips []net.IP, allowUnspecified bool) (v4IPs, v6IPs []net.IP) {
	seen := make(map[string]struct{}, len(ips))
	for _, raw := range ips {
		if len(raw) == 0 {
			continue
		}
		if !allowUnspecified && raw.IsUnspecified() {
			continue
		}
		if ip4 := raw.To4(); ip4 != nil {
			s := ip4.String()
			if _, ok := seen[s]; !ok {
				seen[s] = struct{}{}
				v4IPs = append(v4IPs, ip4)
			}
			continue
		}
		ip6 := raw.To16()
		if ip6 != nil {
			s := ip6.String()
			if _, ok := seen[s]; !ok {
				seen[s] = struct{}{}
				v6IPs = append(v6IPs, ip6)
			}
		}
	}
	return v4IPs, v6IPs
}

func setupFakeTCPBlockRSTWithRunner(r commandRunner, rule FakeTCPRSTRule) (*closerFuncs, error) {
	if rule.Port == 0 {
		return nil, errors.New("faketcp firewall rule requires a non-zero port")
	}

	v4IPs, v6IPs := splitFakeTCPIPs(rule.IPs, false)
	enableV4 := rule.EnableIPv4
	enableV6 := rule.EnableIPv6
	if !rule.IsServer && !enableV4 && !enableV6 {
		enableV4 = len(v4IPs) > 0
		enableV6 = len(v6IPs) > 0
	}
	if !enableV4 && !enableV6 {
		return nil, errors.New("faketcp firewall rule must enable at least one IP family")
	}
	if !rule.IsServer {
		if enableV4 && len(v4IPs) == 0 {
			enableV4 = false
		}
		if enableV6 && len(v6IPs) == 0 {
			enableV6 = false
		}
		if !enableV4 && !enableV6 {
			return nil, errors.New("faketcp client firewall rule requires at least one resolved server IP")
		}
	}

	switch strings.ToLower(os.Getenv(firewallBackendEnv)) {
	case "nftables", "nft":
		return setupNFTablesFakeTCPRST(r, rule, enableV4, enableV6, v4IPs, v6IPs)
	case "iptables", "ipt":
		return setupIPTablesFakeTCPRST(r, rule, enableV4, enableV6, v4IPs, v6IPs)
	default:
		if _, err := r.LookPath("nft"); err == nil {
			return setupNFTablesFakeTCPRST(r, rule, enableV4, enableV6, v4IPs, v6IPs)
		}
		return setupIPTablesFakeTCPRST(r, rule, enableV4, enableV6, v4IPs, v6IPs)
	}
}

func sanitizeFirewallTag(raw string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(raw)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' {
			b.WriteRune(r)
			if b.Len() >= 16 {
				break
			}
		}
	}
	return b.String()
}

func setupNFTablesFakeTCPRST(r commandRunner, rule FakeTCPRSTRule, enableV4, enableV6 bool, v4IPs, v6IPs []net.IP) (*closerFuncs, error) {
	cleanup := &closerFuncs{}
	portStr := strconv.Itoa(int(rule.Port))
	suffix := randomHexSuffix()
	tag := sanitizeFirewallTag(os.Getenv(firewallTagEnv))

	installFamily := func(family string, ips []net.IP) (*closerFuncs, error) {
		famCleanup := &closerFuncs{}
		nft := func(args ...string) error {
			return r.Run("nft", args...)
		}
		role := "c"
		if rule.IsServer {
			role = "s"
		}
		hash := shortHash(fmt.Sprintf("ftcp|%s|%s|%d", role, family, rule.Port))
		tableName := fmt.Sprintf("hysteria_ftcp_%s_%s", hash, suffix)
		if tag != "" {
			tableName = fmt.Sprintf("hysteria_ftcp_%s_%s_%s", tag, hash, suffix)
		}
		if err := nft("add", "table", family, tableName); err != nil {
			return nil, err
		}
		famCleanup.add(func() error { return nft("delete", "table", family, tableName) })

		// Priority -300 (raw) runs BEFORE nf_conntrack (-200) using standard nft_chain_filter
		// (requires no kmod-ipt-raw) so kernel RSTs never poison conntrack state on OpenWrt fw4.
		if err := nft("add", "chain", family, tableName, "output",
			"{", "type", "filter", "hook", "output", "priority", "-300;", "policy", "accept;", "}"); err != nil {
			_ = famCleanup.Close()
			return nil, err
		}

		if rule.IsServer {
			if len(ips) == 0 {
				if err := nft("add", "rule", family, tableName, "output",
					"tcp", "sport", portStr, "tcp", "flags", "&", "rst", "!=", "0", "drop"); err != nil {
					_ = famCleanup.Close()
					return nil, err
				}
			} else {
				for _, ip := range ips {
					if err := nft("add", "rule", family, tableName, "output",
						family, "saddr", ip.String(),
						"tcp", "sport", portStr, "tcp", "flags", "&", "rst", "!=", "0", "drop"); err != nil {
						_ = famCleanup.Close()
						return nil, err
					}
				}
			}
		} else {
			for _, ip := range ips {
				if err := nft("add", "rule", family, tableName, "output",
					family, "daddr", ip.String(),
					"tcp", "dport", portStr, "tcp", "flags", "&", "rst", "!=", "0", "drop"); err != nil {
					_ = famCleanup.Close()
					return nil, err
				}
			}
		}
		return famCleanup, nil
	}

	v4OK := false
	if enableV4 {
		c4, err := installFamily("ip", v4IPs)
		if err != nil {
			_ = cleanup.Close()
			return nil, fmt.Errorf("failed to install IPv4 nftables FakeTCP anti-RST rule (needs root/CAP_NET_ADMIN or set disableFirewall: true): %w", err)
		}
		cleanup.add(c4.Close)
		v4OK = true
	}

	if enableV6 {
		c6, err := installFamily("ip6", v6IPs)
		if err != nil {
			// On IPv4-only OpenWrt hosts with dual-stack server hostnames, degrade gracefully
			// when IPv4 rules succeeded and IPv6 nftables is unavailable.
			if !rule.IsServer && v4OK {
				if rule.Warn != nil {
					rule.Warn("failed to install IPv6 nftables FakeTCP anti-RST rule; continuing with IPv4 only", err)
				}
			} else {
				_ = cleanup.Close()
				return nil, fmt.Errorf("failed to install IPv6 nftables FakeTCP anti-RST rule (needs root/CAP_NET_ADMIN or set disableFirewall: true): %w", err)
			}
		} else {
			cleanup.add(c6.Close)
		}
	}

	return cleanup, nil
}

func setupIPTablesFakeTCPRST(r commandRunner, rule FakeTCPRSTRule, enableV4, enableV6 bool, v4IPs, v6IPs []net.IP) (*closerFuncs, error) {
	cleanup := &closerFuncs{}
	portStr := strconv.Itoa(int(rule.Port))

	installBin := func(bin string, ips []net.IP) (*closerFuncs, error) {
		if _, err := r.LookPath(bin); err != nil {
			return nil, err
		}
		famCleanup := &closerFuncs{}
		ipt := func(args ...string) error {
			return r.Run(bin, append([]string{"-w"}, args...)...)
		}

		// Build list of rule matchers for this family.
		var matchList [][]string
		if rule.IsServer {
			if len(ips) == 0 {
				matchList = append(matchList, []string{"-p", "tcp", "--sport", portStr, "--tcp-flags", "RST", "RST", "-j", "DROP"})
			} else {
				for _, ip := range ips {
					matchList = append(matchList, []string{"-s", ip.String(), "-p", "tcp", "--sport", portStr, "--tcp-flags", "RST", "RST", "-j", "DROP"})
				}
			}
		} else {
			for _, ip := range ips {
				matchList = append(matchList, []string{"-d", ip.String(), "-p", "tcp", "--dport", portStr, "--tcp-flags", "RST", "RST", "-j", "DROP"})
			}
		}

		filterWarned := false
		for _, match := range matchList {
			// Prefer raw table (runs before nf_conntrack); fall back to filter table on stripped OpenWrt without kmod-ipt-raw.
			table := "raw"
			insertRaw := append([]string{"-t", "raw", "-I", "OUTPUT", "1"}, match...)
			if err := ipt(insertRaw...); err != nil {
				table = "filter"
				insertFilter := append([]string{"-t", "filter", "-I", "OUTPUT", "1"}, match...)
				if err2 := ipt(insertFilter...); err2 != nil {
					_ = famCleanup.Close()
					return nil, fmt.Errorf("raw table failed (%v) and filter table fallback failed: %w", err, err2)
				}
				if !filterWarned && rule.Warn != nil {
					filterWarned = true
					rule.Warn("iptables raw table unavailable; fell back to filter table (conntrack may mark FakeTCP packets INVALID on strict firewalls — install kmod-ipt-raw or use nftables)", err)
				}
			}
			delArgs := append([]string{"-t", table, "-D", "OUTPUT"}, match...)
			famCleanup.add(func() error { return ipt(delArgs...) })
		}
		return famCleanup, nil
	}

	v4OK := false
	if enableV4 {
		c4, err := installBin("iptables", v4IPs)
		if err != nil {
			_ = cleanup.Close()
			return nil, fmt.Errorf("failed to install IPv4 iptables FakeTCP anti-RST rule (needs root/CAP_NET_ADMIN or set disableFirewall: true): %w", err)
		}
		cleanup.add(c4.Close)
		v4OK = true
	}

	if enableV6 {
		c6, err := installBin("ip6tables", v6IPs)
		if err != nil {
			if !rule.IsServer && v4OK {
				if rule.Warn != nil {
					rule.Warn("failed to install IPv6 ip6tables FakeTCP anti-RST rule; continuing with IPv4 only", err)
				}
			} else {
				_ = cleanup.Close()
				return nil, fmt.Errorf("failed to install IPv6 ip6tables FakeTCP anti-RST rule (needs root/CAP_NET_ADMIN or set disableFirewall: true): %w", err)
			}
		} else {
			cleanup.add(c6.Close)
		}
	}

	return cleanup, nil
}
