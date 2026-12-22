package cmd

import (
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/apernet/hysteria/app/v2/internal/firewall"
	"github.com/apernet/hysteria/core/v2/client"
	"github.com/stretchr/testify/assert"

	"github.com/spf13/viper"
)

// TestClientConfig tests the parsing of the client config
func TestClientConfig(t *testing.T) {
	viper.SetConfigFile("client_test.yaml")
	err := viper.ReadInConfig()
	assert.NoError(t, err)
	var config clientConfig
	err = viper.Unmarshal(&config)
	assert.NoError(t, err)
	assertAllFieldsSet(t, config, "client")
	assert.Equal(t, config, clientConfig{
		Server: "example.com",
		Auth:   "weak_ahh_password",
		Realm: clientConfigRealm{
			STUNServers:  []string{"stun1.example.com:3478", "stun2.example.com:3478"},
			STUNTimeout:  6 * time.Second,
			PunchTimeout: 12 * time.Second,
			Insecure:     true,
			IPMode:       "v4",
			PortMapping: realmPortMappingConfig{
				Enabled:  true,
				Timeout:  3 * time.Second,
				Lifetime: 2 * time.Hour,
			},
		},
		Transport: clientConfigTransport{
			Type: "udp",
			UDP: clientConfigTransportUDP{
				HopInterval:    30 * time.Second,
				MinHopInterval: 10 * time.Second,
				MaxHopInterval: 50 * time.Second,
			},
			FakeTCP: clientConfigTransportFakeTCP{
				HandshakeTimeout: 8 * time.Second,
				DisableFirewall:  true,
			},
		},
		Obfs: clientConfigObfs{
			Type: "salamander",
			Salamander: clientConfigObfsSalamander{
				Password: "cry_me_a_r1ver",
			},
			Gecko: clientConfigObfsGecko{
				Password:      "g3ck0_in_the_wall",
				MinPacketSize: 100,
				MaxPacketSize: 1200,
			},
		},
		TLS: clientConfigTLS{
			SNI:               "another.example.com",
			Insecure:          true,
			PinSHA256:         "114515DEADBEEF",
			CA:                "custom_ca.crt",
			ClientCertificate: "client.crt",
			ClientKey:         "client.key",
			ECH:               "AEv+DQBHAAAgACB3rc0Q",
		},
		QUIC: clientConfigQUIC{
			InitStreamReceiveWindow:     1145141,
			MaxStreamReceiveWindow:      1145142,
			InitConnectionReceiveWindow: 1145143,
			MaxConnectionReceiveWindow:  1145144,
			MaxIdleTimeout:              10 * time.Second,
			KeepAlivePeriod:             4 * time.Second,
			DisablePathMTUDiscovery:     true,
			DisableChromeParrot:         true,
			Sockopts: clientConfigQUICSockopts{
				BindInterface:       stringRef("eth0"),
				FirewallMark:        uint32Ref(1234),
				FdControlUnixSocket: stringRef("test.sock"),
			},
		},
		Mimic: mimicConfig{
			Enabled:   true,
			Interface: "eth0",
			XDPMode:   "skb",
			Path:      "/usr/bin/mimic",
			ExtraArgs: []string{"--padding", "random"},
		},
		Congestion: clientConfigCongestion{
			Type:       "bbr",
			BBRProfile: "aggressive",
		},
		Bandwidth: clientConfigBandwidth{
			Up:                      "200 mbps",
			Down:                    "1 gbps",
			DisableLossCompensation: true,
		},
		FastOpen: true,
		Lazy:     true,
		SOCKS5: &socks5Config{
			Listen:     "127.0.0.1:1080",
			Username:   "anon",
			Password:   "bro",
			DisableUDP: true,
		},
		HTTP: &httpConfig{
			Listen:   "127.0.0.1:8080",
			Username: "qqq",
			Password: "bruh",
			Realm:    "martian",
		},
		TCPForwarding: []tcpForwardingEntry{
			{
				Listen: "127.0.0.1:8088",
				Remote: "internal.example.com:80",
			},
		},
		UDPForwarding: []udpForwardingEntry{
			{
				Listen:  "127.0.0.1:5353",
				Remote:  "internal.example.com:53",
				Timeout: 50 * time.Second,
			},
		},
		TCPTProxy: &tcpTProxyConfig{
			Listen: "127.0.0.1:2500",
		},
		UDPTProxy: &udpTProxyConfig{
			Listen:  "127.0.0.1:2501",
			Timeout: 20 * time.Second,
		},
		TCPRedirect: &tcpRedirectConfig{
			Listen: "127.0.0.1:3500",
		},
		TUN: &tunConfig{
			Name:    "hytun",
			MTU:     1500,
			Timeout: 60 * time.Second,
			Address: struct {
				IPv4 string `mapstructure:"ipv4"`
				IPv6 string `mapstructure:"ipv6"`
			}{IPv4: "100.100.100.101/30", IPv6: "2001::ffff:ffff:ffff:fff1/126"},
			Route: &struct {
				IPv4        []string `mapstructure:"ipv4"`
				IPv6        []string `mapstructure:"ipv6"`
				IPv4Exclude []string `mapstructure:"ipv4Exclude"`
				IPv6Exclude []string `mapstructure:"ipv6Exclude"`
			}{
				IPv4:        []string{"0.0.0.0/0"},
				IPv6:        []string{"2000::/3"},
				IPv4Exclude: []string{"192.0.2.1/32"},
				IPv6Exclude: []string{"2001:db8::1/128"},
			},
		},
	})
}

// TestClientConfigURI tests URI-related functions of clientConfig
func TestClientConfigURI(t *testing.T) {
	tests := []struct {
		uri    string
		uriOK  bool
		config *clientConfig
	}{
		{
			uri:   "hysteria2://god@zilla.jp/",
			uriOK: true,
			config: &clientConfig{
				Server: "zilla.jp",
				Auth:   "god",
			},
		},
		{
			uri:   "hysteria2://john:wick@continental.org:4443/",
			uriOK: true,
			config: &clientConfig{
				Server: "continental.org:4443",
				Auth:   "john:wick",
			},
		},
		{
			uri:   "hysteria2://saul@better.call:7000-10000,20000/",
			uriOK: true,
			config: &clientConfig{
				Server: "better.call:7000-10000,20000",
				Auth:   "saul",
			},
		},
		{
			uri:   "hysteria2://noauth.com/?ech=AAj%2BDQAEAAAAAA%3D%3D&insecure=1&obfs=salamander&obfs-password=66ccff&pinSHA256=deadbeef&sni=crap.cc",
			uriOK: true,
			config: &clientConfig{
				Server: "noauth.com",
				Auth:   "",
				Obfs: clientConfigObfs{
					Type: "salamander",
					Salamander: clientConfigObfsSalamander{
						Password: "66ccff",
					},
				},
				TLS: clientConfigTLS{
					SNI:       "crap.cc",
					Insecure:  true,
					PinSHA256: "deadbeef",
					ECH:       "AAj+DQAEAAAAAA==",
				},
			},
		},
		{
			uri:   "hysteria2://pw@geckotown.com:8443/?obfs=gecko&obfs-password=hidden",
			uriOK: true,
			config: &clientConfig{
				Server: "geckotown.com:8443",
				Auth:   "pw",
				Obfs: clientConfigObfs{
					Type: "gecko",
					Gecko: clientConfigObfsGecko{
						Password: "hidden",
					},
				},
			},
		},
		{
			uri:    "invalid.bs",
			uriOK:  false,
			config: nil,
		},
		{
			uri:    "https://www.google.com/search?q=test",
			uriOK:  false,
			config: nil,
		},
	}
	for _, test := range tests {
		t.Run(test.uri, func(t *testing.T) {
			// Test parseURI
			nc := &clientConfig{Server: test.uri}
			assert.Equal(t, nc.parseURI(), test.uriOK)
			if test.uriOK {
				assert.Equal(t, nc, test.config)
			}
			// Test URI generation
			if test.config != nil {
				assert.Equal(t, test.config.URI(), test.uri)
			}
		})
	}
}

func TestClientConfigParseRealmAddr(t *testing.T) {
	c := &clientConfig{Server: "realm+http://token@example.com/realm?stun=stun1.example.com:3478&stun=stun2.example.com:3478"}
	addr, ok, err := c.parseRealmAddr()
	assert.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, "http", addr.RendezvousScheme)
	assert.Equal(t, "token", addr.Token)
	assert.Equal(t, "realm", addr.RealmID)
	assert.Equal(t, []string{"stun1.example.com:3478", "stun2.example.com:3478"}, c.realmSTUNServers(addr))
}

func TestClientConfigRealmSTUNServers(t *testing.T) {
	addr, ok, err := (&clientConfig{Server: "realm://token@example.com/realm"}).parseRealmAddr()
	assert.NoError(t, err)
	assert.True(t, ok)

	c := &clientConfig{}
	assert.Equal(t, defaultRealmSTUNServers, c.realmSTUNServers(addr))

	c.Realm.STUNServers = []string{"custom.example.com:3478"}
	assert.Equal(t, []string{"custom.example.com:3478"}, c.realmSTUNServers(addr))
}

func TestClientConfigParseInvalidRealmAddr(t *testing.T) {
	_, ok, err := (&clientConfig{Server: "realm://example.com/realm"}).parseRealmAddr()
	assert.True(t, ok)
	assert.Error(t, err)
}

func TestSingleUseConnFactory(t *testing.T) {
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	assert.NoError(t, err)
	defer conn.Close()

	f := &singleUseConnFactory{Open: func() (net.PacketConn, error) { return conn, nil }}
	got, err := f.New(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443})
	assert.NoError(t, err)
	assert.Equal(t, conn, got)

	_, err = f.New(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443})
	assert.Error(t, err)
}

func TestParseAddrPorts(t *testing.T) {
	addrs, err := parseAddrPorts([]string{"198.51.100.20:4433", "[2001:db8::1]:4433"})
	assert.NoError(t, err)
	assert.Equal(t, []netip.AddrPort{
		netip.MustParseAddrPort("198.51.100.20:4433"),
		netip.MustParseAddrPort("[2001:db8::1]:4433"),
	}, addrs)

	_, err = parseAddrPorts([]string{"not-an-address"})
	assert.Error(t, err)
}

func TestClientFillCongestionConfig(t *testing.T) {
	t.Run("defaults to bbr standard", func(t *testing.T) {
		hyConfig := &client.Config{}
		err := (&clientConfig{}).fillCongestionConfig(hyConfig)
		assert.NoError(t, err)
		assert.Equal(t, "bbr", hyConfig.CongestionConfig.Type)
		assert.Equal(t, "standard", hyConfig.CongestionConfig.BBRProfile)
	})

	t.Run("reno ignores bbr profile", func(t *testing.T) {
		hyConfig := &client.Config{}
		err := (&clientConfig{
			Congestion: clientConfigCongestion{
				Type:       "reno",
				BBRProfile: "definitely-invalid",
			},
		}).fillCongestionConfig(hyConfig)
		assert.NoError(t, err)
		assert.Equal(t, "reno", hyConfig.CongestionConfig.Type)
		assert.Empty(t, hyConfig.CongestionConfig.BBRProfile)
	})

	t.Run("rejects invalid type", func(t *testing.T) {
		err := (&clientConfig{
			Congestion: clientConfigCongestion{Type: "cubic"},
		}).fillCongestionConfig(&client.Config{})
		assert.EqualError(t, err, `invalid config: congestion.type: unsupported congestion type "cubic"`)
	})

	t.Run("rejects invalid bbr profile", func(t *testing.T) {
		err := (&clientConfig{
			Congestion: clientConfigCongestion{
				Type:       "bbr",
				BBRProfile: "turbo",
			},
		}).fillCongestionConfig(&client.Config{})
		assert.EqualError(t, err, `invalid config: congestion.bbrProfile: unsupported BBR profile "turbo"`)
	})
}

func TestClientTransportUDPHopIntervalConfig(t *testing.T) {
	t.Run("fixed interval", func(t *testing.T) {
		cfg, err := (clientConfigTransportUDP{HopInterval: 30 * time.Second}).hopIntervalConfig()
		assert.NoError(t, err)
		assert.Equal(t, 30*time.Second, cfg.Min)
		assert.Equal(t, 30*time.Second, cfg.Max)
	})

	t.Run("range interval", func(t *testing.T) {
		cfg, err := (clientConfigTransportUDP{
			MinHopInterval: 10 * time.Second,
			MaxHopInterval: 30 * time.Second,
		}).hopIntervalConfig()
		assert.NoError(t, err)
		assert.Equal(t, 10*time.Second, cfg.Min)
		assert.Equal(t, 30*time.Second, cfg.Max)
	})

	t.Run("default interval", func(t *testing.T) {
		cfg, err := (clientConfigTransportUDP{}).hopIntervalConfig()
		assert.NoError(t, err)
		assert.Zero(t, cfg.Min)
		assert.Zero(t, cfg.Max)
	})

	t.Run("rejects mixed fields", func(t *testing.T) {
		_, err := (clientConfigTransportUDP{
			HopInterval:    30 * time.Second,
			MinHopInterval: 10 * time.Second,
			MaxHopInterval: 30 * time.Second,
		}).hopIntervalConfig()
		assert.EqualError(t, err, "hopInterval cannot be used together with minHopInterval or maxHopInterval")
	})

	t.Run("rejects partial range", func(t *testing.T) {
		_, err := (clientConfigTransportUDP{
			MinHopInterval: 10 * time.Second,
		}).hopIntervalConfig()
		assert.EqualError(t, err, "minHopInterval and maxHopInterval must both be set")
	})
}

func TestClientFakeTCPConfigAndValidation(t *testing.T) {
	t.Run("valid faketcp forces DisableGSO and DisablePathMTUDiscovery", func(t *testing.T) {
		cfg := clientConfig{
			Server: "198.51.100.10:443",
			Auth:   "secret",
			Transport: clientConfigTransport{
				Type: "faketcp",
				FakeTCP: clientConfigTransportFakeTCP{
					HandshakeTimeout: 5 * time.Second,
					DisableFirewall:  true,
				},
			},
		}
		hyCfg, err := cfg.Config()
		assert.NoError(t, err)
		assert.NotNil(t, hyCfg.ConnFactory)
		assert.True(t, hyCfg.QUICConfig.DisableGSO)
		assert.True(t, hyCfg.QUICConfig.DisablePathMTUDiscovery)
		assert.True(t, hyCfg.QUICConfig.DisableChromeParrot)
		assert.Equal(t, uint16(1200), hyCfg.QUICConfig.InitialPacketSize)
	})

	t.Run("rejects faketcp with mimic", func(t *testing.T) {
		cfg := clientConfig{
			Server:    "198.51.100.10:443",
			Transport: clientConfigTransport{Type: "faketcp"},
			Mimic:     mimicConfig{Enabled: true},
		}
		_, err := cfg.Config()
		assert.ErrorContains(t, err, "mimic")
	})

	t.Run("rejects faketcp with port hopping", func(t *testing.T) {
		cfg := clientConfig{
			Server:    "198.51.100.10:20000-20010",
			Transport: clientConfigTransport{Type: "faketcp"},
		}
		_, err := cfg.Config()
		assert.ErrorContains(t, err, "port hopping")
	})

	t.Run("rejects faketcp with realm", func(t *testing.T) {
		cfg := clientConfig{
			Server:    "realm://example.com:443/room1",
			Transport: clientConfigTransport{Type: "faketcp"},
		}
		_, err := cfg.Config()
		assert.ErrorContains(t, err, "realm")
	})

	t.Run("rejects faketcp with fdControlUnixSocket", func(t *testing.T) {
		cfg := clientConfig{
			Server:    "198.51.100.10:443",
			Transport: clientConfigTransport{Type: "faketcp"},
			QUIC: clientConfigQUIC{
				Sockopts: clientConfigQUICSockopts{
					FdControlUnixSocket: stringRef("/tmp/test.sock"),
				},
			},
		}
		_, err := cfg.Config()
		assert.ErrorContains(t, err, "fdControlUnixSocket")
	})

	t.Run("rejects out-of-range handshakeTimeout", func(t *testing.T) {
		cfg := clientConfig{
			Server: "198.51.100.10:443",
			Transport: clientConfigTransport{
				Type:    "faketcp",
				FakeTCP: clientConfigTransportFakeTCP{HandshakeTimeout: 500 * time.Millisecond},
			},
		}
		_, err := cfg.Config()
		assert.ErrorContains(t, err, "handshakeTimeout")
	})

	t.Run("rejects faketcp with hysteria2 URI port hopping", func(t *testing.T) {
		cfg := clientConfig{
			Server:    "hysteria2://pass@198.51.100.10:20000-20010/",
			Transport: clientConfigTransport{Type: "faketcp"},
		}
		_, err := cfg.Config()
		assert.ErrorContains(t, err, "port hopping")
	})

	t.Run("validates gecko packet sizes with faketcp MTU budget", func(t *testing.T) {
		okDefault := clientConfig{
			Server:    "198.51.100.10:443",
			Transport: clientConfigTransport{Type: "faketcp"},
			Obfs: clientConfigObfs{
				Type:  "gecko",
				Gecko: clientConfigObfsGecko{Password: "test-psk"},
			},
		}
		_, err := okDefault.Config()
		assert.NoError(t, err)

		okBoundary := clientConfig{
			Server:    "198.51.100.10:443",
			Transport: clientConfigTransport{Type: "faketcp"},
			Obfs: clientConfigObfs{
				Type:  "gecko",
				Gecko: clientConfigObfsGecko{Password: "test-psk", MinPacketSize: 512, MaxPacketSize: 1208},
			},
		}
		_, err = okBoundary.Config()
		assert.NoError(t, err)

		badMax := clientConfig{
			Server:    "198.51.100.10:443",
			Transport: clientConfigTransport{Type: "faketcp"},
			Obfs: clientConfigObfs{
				Type:  "gecko",
				Gecko: clientConfigObfsGecko{Password: "test-psk", MaxPacketSize: 1209},
			},
		}
		var ce configError
		_, err = badMax.Config()
		assert.ErrorAs(t, err, &ce)
		assert.Equal(t, "obfs.gecko.maxPacketSize", ce.Field)

		badMin := clientConfig{
			Server:    "198.51.100.10:443",
			Transport: clientConfigTransport{Type: "faketcp"},
			Obfs: clientConfigObfs{
				Type:  "gecko",
				Gecko: clientConfigObfsGecko{Password: "test-psk", MinPacketSize: 1209},
			},
		}
		_, err = badMin.Config()
		assert.ErrorAs(t, err, &ce)
		assert.Equal(t, "obfs.gecko.minPacketSize", ce.Field)

		badURI := clientConfig{
			Server:    "hysteria2://pass@198.51.100.10:443/?obfs=gecko&obfs-password=test",
			Transport: clientConfigTransport{Type: "faketcp"},
			Obfs: clientConfigObfs{
				Gecko: clientConfigObfsGecko{MaxPacketSize: 1400},
			},
		}
		_, err = badURI.Config()
		assert.ErrorAs(t, err, &ce)
		assert.Equal(t, "obfs.gecko.maxPacketSize", ce.Field)

		okExactBoundary := clientConfig{
			Server:    "198.51.100.10:443",
			Transport: clientConfigTransport{Type: "FakeTCP"},
			Obfs: clientConfigObfs{
				Type:  "GeCkO",
				Gecko: clientConfigObfsGecko{Password: "test-psk", MinPacketSize: 1208, MaxPacketSize: 1208},
			},
		}
		_, err = okExactBoundary.Config()
		assert.NoError(t, err)

		for _, tc := range []struct {
			name      string
			min, max  int
			wantField string
		}{
			{name: "min=1208 with default max=1200", min: 1208, max: 0, wantField: "obfs.gecko"},
			{name: "default min=512 with max=400", min: 0, max: 400, wantField: "obfs.gecko"},
			{name: "min greater than max", min: 1000, max: 900, wantField: "obfs.gecko"},
			{name: "negative min", min: -1, max: 1200, wantField: "obfs.gecko.minPacketSize"},
			{name: "negative max", min: 512, max: -1, wantField: "obfs.gecko.maxPacketSize"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				cfg := clientConfig{
					Server:    "198.51.100.10:443",
					Transport: clientConfigTransport{Type: "FakeTCP"},
					Obfs: clientConfigObfs{
						Type:  "GeCkO",
						Gecko: clientConfigObfsGecko{Password: "test-psk", MinPacketSize: tc.min, MaxPacketSize: tc.max},
					},
				}
				var gotErr configError
				_, err := cfg.Config()
				assert.ErrorAs(t, err, &gotErr)
				assert.Equal(t, tc.wantField, gotErr.Field)
			})
		}

		okUDP := clientConfig{
			Server:    "198.51.100.10:443",
			Transport: clientConfigTransport{Type: "udp"},
			Obfs: clientConfigObfs{
				Type:  "gecko",
				Gecko: clientConfigObfsGecko{Password: "test-psk", MaxPacketSize: 1500},
			},
		}
		_, err = okUDP.Config()
		assert.NoError(t, err)
	})
}

type closeFunc func() error

func (f closeFunc) Close() error { return f() }

func TestFakeTCPFirewallManagerDynamicReconnect(t *testing.T) {
	var installed []string
	var closed []string
	mgr := newFakeTCPFirewallManager(false)
	mgr.setupFn = func(rule firewall.FakeTCPRSTRule) (io.Closer, error) {
		key := rule.IPs[0].String()
		installed = append(installed, key)
		return closeFunc(func() error {
			closed = append(closed, key)
			return nil
		}), nil
	}

	addr1 := &net.UDPAddr{IP: net.ParseIP("198.51.100.1"), Port: 443}
	addr2 := &net.UDPAddr{IP: net.ParseIP("198.51.100.2"), Port: 443}

	// First dial installs rule; concurrent/repeat acquire on same IP shares ref without re-installing.
	rel1a, err := mgr.Acquire(addr1)
	assert.NoError(t, err)
	rel1b, err := mgr.Acquire(addr1)
	assert.NoError(t, err)
	assert.Equal(t, []string{"198.51.100.1"}, installed)

	// Releasing one ref keeps rule active while second ref remains.
	rel1a()
	rel1a() // idempotent
	assert.Empty(t, closed)

	// Reconnect after DDNS change acquires rule for new IP, then releasing old ref reclaims old IP rule immediately.
	rel2, err := mgr.Acquire(addr2)
	assert.NoError(t, err)
	assert.Equal(t, []string{"198.51.100.1", "198.51.100.2"}, installed)

	rel1b()
	assert.Equal(t, []string{"198.51.100.1"}, closed)

	// Close cleans up remaining active handles.
	assert.NoError(t, mgr.Close())
	assert.Equal(t, []string{"198.51.100.1", "198.51.100.2"}, closed)

	// Releasing after manager Close is a safe no-op.
	rel2()

	// Dial failure via fakeTCPFWConnFactory immediately rolls back the acquired rule.
	dialErrMgr := newFakeTCPFirewallManager(false)
	var dialRollback []string
	dialErrMgr.setupFn = func(rule firewall.FakeTCPRSTRule) (io.Closer, error) {
		key := rule.IPs[0].String()
		return closeFunc(func() error {
			dialRollback = append(dialRollback, key)
			return nil
		}), nil
	}
	factory := &fakeTCPFWConnFactory{
		inner: failingConnFactory{err: assert.AnError},
		fw:    dialErrMgr,
	}
	_, err = factory.New(addr1)
	assert.ErrorIs(t, err, assert.AnError)
	assert.Equal(t, []string{"198.51.100.1"}, dialRollback)
	assert.NoError(t, dialErrMgr.Close())

	// Disabled manager never installs rules.
	disabledMgr := newFakeTCPFirewallManager(true)
	called := false
	disabledMgr.setupFn = func(firewall.FakeTCPRSTRule) (io.Closer, error) {
		called = true
		return nil, nil
	}
	relDis, err := disabledMgr.Acquire(addr1)
	assert.NoError(t, err)
	relDis()
	assert.False(t, called)
	assert.NoError(t, disabledMgr.Close())
}

type failingConnFactory struct {
	err error
}

func (f failingConnFactory) New(net.Addr) (net.PacketConn, error) {
	return nil, f.err
}

func stringRef(s string) *string {
	return &s
}

func uint32Ref(i uint32) *uint32 {
	return &i
}
