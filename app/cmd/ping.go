package cmd

import (
	"context"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"go.uber.org/zap"

	"github.com/apernet/hysteria/core/v2/client"
)

// pingCmd represents the ping command
var pingCmd = &cobra.Command{
	Use:   "ping address",
	Short: "Ping mode",
	Long:  "Perform a TCP ping to a specified remote address through the proxy server. Can be used as a simple connectivity test.",
	Run:   runPingCmd,
}

func init() {
	rootCmd.AddCommand(pingCmd)
}

func runPingCmd(cmd *cobra.Command, args []string) {
	logger.Info("ping mode")

	if len(args) != 1 {
		logger.Fatal("must specify one and only one address")
	}
	addr := args[0]
	runPing(defaultViper, addr)
}

func runPing(v *viper.Viper, addr string) {
	if msg, err := runPingE(v, addr); err != nil {
		logger.Fatal(msg, zap.Error(err))
	}
}

func runPingE(v *viper.Viper, addr string) (string, error) {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := v.ReadInConfig(); err != nil {
		return "failed to read client config", err
	}
	var config clientConfig
	if err := v.Unmarshal(&config); err != nil {
		return "failed to parse client config", err
	}
	fwMgr := newFakeTCPFirewallManager(config.Transport.FakeTCP.DisableFirewall)
	defer fwMgr.Close()

	hyConfig, err := config.configWithFakeTCPFW(fwMgr)
	if err != nil {
		return "failed to load client config", err
	}

	mimicInst := config.startMimic()
	defer mimicInst.Close()

	type initRes struct {
		c    client.Client
		info *client.HandshakeInfo
		err  error
	}
	initCh := make(chan initRes, 1)
	go func() {
		c, info, err := client.NewClient(hyConfig)
		initCh <- initRes{c: c, info: info, err: err}
	}()

	var c client.Client
	var info *client.HandshakeInfo
	select {
	case <-ctx.Done():
		logger.Info("received signal, shutting down gracefully")
		go func() {
			if r := <-initCh; r.c != nil {
				_ = r.c.Close()
			}
		}()
		return "", nil
	case r := <-initCh:
		if r.err != nil {
			return "failed to initialize client", r.err
		}
		c, info = r.c, r.info
	}
	defer c.Close()
	logger.Info("connected to server",
		zap.String("addr", info.ServerAddr.String()),
		zap.Bool("udpEnabled", info.UDPEnabled),
		zap.Uint64("tx", info.Tx))

	logger.Info("connecting", zap.String("addr", addr))
	start := time.Now()
	type tcpRes struct {
		msg string
		err error
	}
	tcpCh := make(chan tcpRes, 1)
	go func() {
		conn, err := c.TCP(addr)
		if err != nil {
			logger.Error("failed to connect", zap.Error(err), zap.String("time", time.Since(start).String()))
			tcpCh <- tcpRes{msg: "failed to connect", err: err}
			return
		}
		_ = conn.Close()
		tcpCh <- tcpRes{}
	}()

	select {
	case <-ctx.Done():
		logger.Info("received signal, shutting down gracefully")
		return "", nil
	case r := <-tcpCh:
		if r.err != nil {
			return r.msg, r.err
		}
	}

	logger.Info("connected", zap.String("time", time.Since(start).String()))
	return "", nil
}
