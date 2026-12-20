//go:build linux

package firewall

import (
	"errors"
	"net"
	"strings"
	"testing"

	eUtils "github.com/apernet/hysteria/extras/v2/utils"
	"github.com/stretchr/testify/require"
)

type fakeRunner struct {
	paths map[string]bool
	cmds  [][]string
	fail  int
}

func (r *fakeRunner) LookPath(file string) (string, error) {
	if r.paths[file] {
		return "/usr/sbin/" + file, nil
	}
	return "", errors.New("not found")
}

func (r *fakeRunner) Run(name string, args ...string) error {
	r.cmds = append(r.cmds, append([]string{name}, args...))
	if r.fail > 0 && len(r.cmds) == r.fail {
		return errors.New("boom")
	}
	return nil
}

func TestSetupUDPPortRedirectWithRunnerNFTables(t *testing.T) {
	runner := &fakeRunner{paths: map[string]bool{"nft": true}}
	addr := &net.UDPAddr{IP: net.IPv4(1, 2, 3, 4), Port: 20000}
	ports := eUtils.PortUnion{{20000, 20002}}

	cleanup, err := setupUDPPortRedirectWithRunner(runner, addr, ports)
	require.NoError(t, err)
	require.NotNil(t, cleanup)
	require.Contains(t, runner.cmds[0], "add")
	require.Contains(t, runner.cmds[0], "table")
	require.Contains(t, runner.cmds[3], "udp")
	require.Contains(t, runner.cmds[3], "dport")
	require.Contains(t, runner.cmds[3], "20001-20002")
	require.Contains(t, runner.cmds[3], ":20000")

	require.NoError(t, cleanup.Close())
	require.Contains(t, runner.cmds[len(runner.cmds)-1], "delete")
}

func TestSetupUDPPortRedirectWithRunnerIPTablesFallback(t *testing.T) {
	runner := &fakeRunner{paths: map[string]bool{"iptables": true}}
	addr := &net.UDPAddr{IP: net.IPv4(1, 2, 3, 4), Port: 20000}
	ports := eUtils.PortUnion{{20000, 20000}, {20002, 20003}}

	cleanup, err := setupUDPPortRedirectWithRunner(runner, addr, ports)
	require.NoError(t, err)
	require.NotNil(t, cleanup)
	require.Equal(t, "iptables", runner.cmds[0][0])
	require.Contains(t, runner.cmds[0], "-N")
	require.Contains(t, runner.cmds[1], "REDIRECT")
	require.Contains(t, runner.cmds[2], "PREROUTING")
	require.Contains(t, runner.cmds[2], "20002:20003")

	require.NoError(t, cleanup.Close())
	foundDelete := false
	for _, cmd := range runner.cmds {
		for _, arg := range cmd {
			if arg == "-D" {
				foundDelete = true
				break
			}
		}
	}
	require.True(t, foundDelete)
}

func TestSetupUDPPortRedirectWithRunnerNFTablesIPv6Specific(t *testing.T) {
	runner := &fakeRunner{paths: map[string]bool{"nft": true}}
	addr := &net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 20000}
	ports := eUtils.PortUnion{{20000, 20002}}

	cleanup, err := setupUDPPortRedirectWithRunner(runner, addr, ports)
	require.NoError(t, err)
	require.NotNil(t, cleanup)

	for _, cmd := range runner.cmds {
		hasUDP := false
		for _, arg := range cmd {
			if arg == "udp" {
				hasUDP = true
				break
			}
		}
		if !hasUDP {
			continue
		}
		hasDnat := false
		hasRedirect := false
		for _, arg := range cmd {
			if arg == "dnat" {
				hasDnat = true
			}
			if arg == "redirect" {
				hasRedirect = true
			}
		}
		require.True(t, hasDnat, "IPv6 specific address rule should use dnat: %v", cmd)
		require.False(t, hasRedirect, "IPv6 specific address rule must not use redirect: %v", cmd)
		require.Contains(t, cmd, "[2001:db8::1]:20000")
	}

	require.NoError(t, cleanup.Close())
}

func TestSetupUDPPortRedirectWithRunnerNFTablesIPv6Unspecified(t *testing.T) {
	runner := &fakeRunner{paths: map[string]bool{"nft": true}}
	addr := &net.UDPAddr{IP: net.IPv6unspecified, Port: 20000}
	ports := eUtils.PortUnion{{20000, 20002}}

	cleanup, err := setupUDPPortRedirectWithRunner(runner, addr, ports)
	require.NoError(t, err)
	require.NotNil(t, cleanup)

	for _, cmd := range runner.cmds {
		hasDnat := false
		for _, arg := range cmd {
			if arg == "dnat" {
				hasDnat = true
				break
			}
		}
		require.False(t, hasDnat, "IPv6 unspecified address rule must not use dnat: %v", cmd)
	}

	require.NoError(t, cleanup.Close())
}

func TestSetupUDPPortRedirectWithRunnerIPTablesIPv6Specific(t *testing.T) {
	runner := &fakeRunner{paths: map[string]bool{"ip6tables": true}}
	addr := &net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 20000}
	ports := eUtils.PortUnion{{20000, 20002}}

	cleanup, err := setupUDPPortRedirectWithRunner(runner, addr, ports)
	require.NoError(t, err)
	require.NotNil(t, cleanup)

	foundTarget := false
	for _, cmd := range runner.cmds {
		hasDNAT := false
		hasREDIRECT := false
		for _, arg := range cmd {
			if arg == "DNAT" {
				hasDNAT = true
			}
			if arg == "REDIRECT" {
				hasREDIRECT = true
			}
		}
		require.False(t, hasREDIRECT, "IPv6 specific address rule must not use REDIRECT: %v", cmd)
		if hasDNAT {
			foundTarget = true
			require.Contains(t, cmd, "[2001:db8::1]:20000")
		}
	}
	require.True(t, foundTarget, "expected a DNAT rule for specific IPv6 bind")

	require.NoError(t, cleanup.Close())
}

func TestSetupUDPPortRedirectWithRunnerIPTablesIPv6Unspecified(t *testing.T) {
	runner := &fakeRunner{paths: map[string]bool{"iptables": true, "ip6tables": true}}
	addr := &net.UDPAddr{IP: net.IPv6unspecified, Port: 20000}
	ports := eUtils.PortUnion{{20000, 20002}}

	cleanup, err := setupUDPPortRedirectWithRunner(runner, addr, ports)
	require.NoError(t, err)
	require.NotNil(t, cleanup)

	for _, cmd := range runner.cmds {
		for _, arg := range cmd {
			require.NotEqual(t, "DNAT", arg, "unspecified address rule must not use DNAT: %v", cmd)
		}
	}

	require.NoError(t, cleanup.Close())
}

func TestSetupUDPPortRedirectWithRunnerIPTablesIPv4Specific(t *testing.T) {
	runner := &fakeRunner{paths: map[string]bool{"iptables": true}}
	addr := &net.UDPAddr{IP: net.IPv4(1, 2, 3, 4), Port: 20000}
	ports := eUtils.PortUnion{{20000, 20002}}

	cleanup, err := setupUDPPortRedirectWithRunner(runner, addr, ports)
	require.NoError(t, err)
	require.NotNil(t, cleanup)

	foundRedirect := false
	for _, cmd := range runner.cmds {
		for _, arg := range cmd {
			require.NotEqual(t, "DNAT", arg, "IPv4 rule must keep REDIRECT, not DNAT: %v", cmd)
			if arg == "REDIRECT" {
				foundRedirect = true
			}
		}
	}
	require.True(t, foundRedirect, "expected REDIRECT rule for IPv4 bind")

	require.NoError(t, cleanup.Close())
}

func TestSetupUDPPortRedirectWithRunnerRollback(t *testing.T) {
	runner := &fakeRunner{
		paths: map[string]bool{"iptables": true},
		fail:  3,
	}
	addr := &net.UDPAddr{IP: net.IPv4(1, 2, 3, 4), Port: 20000}
	ports := eUtils.PortUnion{{20000, 20001}}

	_, err := setupUDPPortRedirectWithRunner(runner, addr, ports)
	require.Error(t, err)
	require.Contains(t, runner.cmds[len(runner.cmds)-1], "-X")
}

// Wildcard listeners must only capture traffic addressed to this host, including
// locally generated traffic. Explicit binds must retain their address filter.
func TestUDPPortRedirectDestinationScope(t *testing.T) {
	for _, backend := range []string{"nftables", "iptables"} {
		t.Run(backend, func(t *testing.T) {
			t.Setenv(firewallBackendEnv, backend)
			for _, tc := range []struct {
				name string
				ip   net.IP
			}{
				{"implicit", nil},
				{"wildcard4", net.IPv4zero},
				{"wildcard6", net.IPv6unspecified},
				{"specific4", net.ParseIP("192.0.2.1")},
				{"specific6", net.ParseIP("2001:db8::1")},
			} {
				t.Run(tc.name, func(t *testing.T) {
					runner := &fakeRunner{paths: map[string]bool{"nft": true, "iptables": true, "ip6tables": true}}
					cleanup, err := setupUDPPortRedirectWithRunner(runner,
						&net.UDPAddr{IP: tc.ip, Port: 443}, eUtils.PortUnion{{443, 443}, {20000, 60000}})
					require.NoError(t, err)
					wildcard := tc.ip == nil || tc.ip.IsUnspecified()
					rules := 0
					var addedIPTablesRules []string
					for _, cmd := range runner.cmds {
						line := strings.Join(cmd, " ")
						if !strings.Contains(line, "dport") {
							continue
						}
						rules++
						if backend == "nftables" {
							if wildcard {
								require.Contains(t, line, "fib daddr type local udp dport")
							} else {
								require.Contains(t, line, "daddr "+tc.ip.String()+" udp dport")
								require.NotContains(t, line, "fib")
							}
						} else {
							if wildcard {
								require.Contains(t, line, "-m addrtype --dst-type LOCAL -p udp")
							} else {
								require.Contains(t, line, "-d "+tc.ip.String()+" -p udp")
								require.NotContains(t, line, "addrtype")
							}
							addedIPTablesRules = append(addedIPTablesRules, line)
						}
					}
					if wildcard {
						require.Equal(t, 4, rules, "both hooks and both IP families")
					} else {
						require.Equal(t, 2, rules, "both hooks for the bound IP family")
					}
					n := len(runner.cmds)
					require.NoError(t, cleanup.Close())
					var deleted []string
					for _, cmd := range runner.cmds[n:] {
						deleted = append(deleted, strings.Join(cmd, " "))
					}
					for _, added := range addedIPTablesRules {
						require.Contains(t, deleted, strings.Replace(added, " -A ", " -D ", 1))
					}
				})
			}
		})
	}
}

type predRunner struct {
	paths  map[string]bool
	cmds   [][]string
	failIf func(name string, args []string) error
}

func (r *predRunner) LookPath(file string) (string, error) {
	if r.paths[file] {
		return "/usr/sbin/" + file, nil
	}
	return "", errors.New("not found")
}

func (r *predRunner) Run(name string, args ...string) error {
	r.cmds = append(r.cmds, append([]string{name}, args...))
	if r.failIf != nil {
		return r.failIf(name, args)
	}
	return nil
}

func TestSetupFakeTCPBlockRSTNFTablesServerAndUniqueTables(t *testing.T) {
	r1 := &predRunner{paths: map[string]bool{"nft": true}}
	r2 := &predRunner{paths: map[string]bool{"nft": true}}

	rule := FakeTCPRSTRule{
		IsServer:   true,
		Port:       443,
		EnableIPv4: true,
		EnableIPv6: true,
	}

	c1, err := setupFakeTCPBlockRSTWithRunner(r1, rule)
	require.NoError(t, err)
	c2, err := setupFakeTCPBlockRSTWithRunner(r2, rule)
	require.NoError(t, err)

	// Verify priority -300 (before nf_conntrack) and unique table names across concurrent instances.
	require.GreaterOrEqual(t, len(r1.cmds), 6)
	table1 := r1.cmds[0][4]
	table2 := r2.cmds[0][4]
	require.True(t, strings.HasPrefix(table1, "hysteria_ftcp_"))
	require.NotEqual(t, table1, table2, "concurrent instances must use unique nftables table names")

	chainLine := strings.Join(r1.cmds[1], " ")
	require.Contains(t, chainLine, "type filter hook output priority -300; policy accept;")

	ruleLine := strings.Join(r1.cmds[2], " ")
	require.Contains(t, ruleLine, "tcp sport 443 tcp flags & rst != 0 drop")

	// Close cleans up both ip and ip6 tables.
	beforeClose := len(r1.cmds)
	require.NoError(t, c1.Close())
	require.NoError(t, c2.Close())
	deleted := 0
	for _, cmd := range r1.cmds[beforeClose:] {
		if strings.Contains(strings.Join(cmd, " "), "delete table") {
			deleted++
		}
	}
	require.Equal(t, 2, deleted)
}

func TestSetupFakeTCPBlockRSTNFTablesClientMultiIPAndOpenWrtIPv6Degrade(t *testing.T) {
	warned := false
	runner := &predRunner{
		paths: map[string]bool{"nft": true},
		failIf: func(name string, args []string) error {
			// Simulate IPv4-only OpenWrt where ip6 family fails.
			if len(args) >= 3 && args[2] == "ip6" {
				return errors.New("ip6 family unsupported")
			}
			return nil
		},
	}

	cleanup, err := setupFakeTCPBlockRSTWithRunner(runner, FakeTCPRSTRule{
		IsServer: false,
		IPs: []net.IP{
			net.ParseIP("198.51.100.1"),
			net.ParseIP("198.51.100.2"),
			net.ParseIP("2001:db8::1"),
		},
		Port: 8443,
		Warn: func(_ string, _ error) { warned = true },
	})
	require.NoError(t, err)
	require.True(t, warned, "expected warning when IPv6 client firewall rule degrades gracefully")

	// Verify both IPv4 destination rules were added.
	var joined []string
	for _, cmd := range runner.cmds {
		joined = append(joined, strings.Join(cmd, " "))
	}
	all := strings.Join(joined, "\n")
	require.Contains(t, all, "ip daddr 198.51.100.1 tcp dport 8443 tcp flags & rst != 0 drop")
	require.Contains(t, all, "ip daddr 198.51.100.2 tcp dport 8443 tcp flags & rst != 0 drop")

	require.NoError(t, cleanup.Close())
}

func TestSetupFakeTCPBlockRSTIPTablesRawToFilterFallback(t *testing.T) {
	// Simulate stripped OpenWrt without kmod-ipt-raw: -t raw fails, must fall back to -t filter AND warn.
	runner := &predRunner{
		paths: map[string]bool{"iptables": true},
		failIf: func(_ string, args []string) error {
			if strings.Contains(strings.Join(args, " "), "-t raw") {
				return errors.New("iptables: Table does not exist (raw)")
			}
			return nil
		},
	}

	var warnMsg string
	cleanup, err := setupFakeTCPBlockRSTWithRunner(runner, FakeTCPRSTRule{
		IsServer:   true,
		IPs:        []net.IP{net.ParseIP("192.0.2.5")},
		Port:       443,
		EnableIPv4: true,
		EnableIPv6: false,
		Warn:       func(msg string, _ error) { warnMsg = msg },
	})
	require.NoError(t, err)
	require.Contains(t, warnMsg, "filter table")

	// First attempt is -t raw, second is -t filter fallback.
	require.Len(t, runner.cmds, 2)
	require.Contains(t, strings.Join(runner.cmds[0], " "), "-t raw -I OUTPUT 1 -s 192.0.2.5 -p tcp --sport 443 --tcp-flags RST RST -j DROP")
	require.Contains(t, strings.Join(runner.cmds[1], " "), "-t filter -I OUTPUT 1 -s 192.0.2.5 -p tcp --sport 443 --tcp-flags RST RST -j DROP")

	// Close must delete from -t filter (the table that actually succeeded).
	require.NoError(t, cleanup.Close())
	require.Len(t, runner.cmds, 3)
	require.Contains(t, strings.Join(runner.cmds[2], " "), "-t filter -D OUTPUT -s 192.0.2.5 -p tcp --sport 443 --tcp-flags RST RST -j DROP")
}

func TestSetupFakeTCPBlockRSTNFTablesTagAndCloseErrorJoin(t *testing.T) {
	t.Setenv(firewallBackendEnv, "nftables")
	t.Setenv(firewallTagEnv, "SVC-01!")

	delErr := errors.New("delete failed")
	runner := &predRunner{
		paths: map[string]bool{"nft": true},
		failIf: func(_ string, args []string) error {
			if len(args) >= 2 && args[0] == "delete" && args[1] == "table" {
				return delErr
			}
			return nil
		},
	}

	cleanup, err := setupFakeTCPBlockRSTWithRunner(runner, FakeTCPRSTRule{
		IsServer:   true,
		Port:       443,
		EnableIPv4: true,
		EnableIPv6: false,
	})
	require.NoError(t, err)
	tableName := runner.cmds[0][4]
	require.True(t, strings.HasPrefix(tableName, "hysteria_ftcp_svc01_"), "got table %s", tableName)

	err = cleanup.Close()
	require.ErrorIs(t, err, delErr)
}

func TestSetupFakeTCPBlockRSTIPTablesRawPreferredAndServerRollback(t *testing.T) {
	// Server dual-stack where ip6tables fails: must strictly fail AND roll back IPv4 raw rule.
	runner := &predRunner{
		paths: map[string]bool{"iptables": true, "ip6tables": true},
		failIf: func(name string, _ []string) error {
			if name == "ip6tables" {
				return errors.New("ip6tables failed")
			}
			return nil
		},
	}

	_, err := setupFakeTCPBlockRSTWithRunner(runner, FakeTCPRSTRule{
		IsServer:   true,
		Port:       443,
		EnableIPv4: true,
		EnableIPv6: true,
	})
	require.Error(t, err)

	// Verify IPv4 rule was inserted in -t raw AND rolled back with -t raw -D OUTPUT.
	var joined []string
	for _, cmd := range runner.cmds {
		joined = append(joined, strings.Join(cmd, " "))
	}
	all := strings.Join(joined, "\n")
	require.Contains(t, all, "iptables -w -t raw -I OUTPUT 1 -p tcp --sport 443 --tcp-flags RST RST -j DROP")
	require.Contains(t, all, "iptables -w -t raw -D OUTPUT -p tcp --sport 443 --tcp-flags RST RST -j DROP")
}
