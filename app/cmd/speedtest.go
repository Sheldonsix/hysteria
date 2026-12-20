package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"go.uber.org/zap"

	"github.com/apernet/hysteria/core/v2/client"
	hyErrors "github.com/apernet/hysteria/core/v2/errors"
	"github.com/apernet/hysteria/extras/v2/outbounds"
	"github.com/apernet/hysteria/extras/v2/outbounds/speedtest"
)

var (
	skipDownload bool
	skipUpload   bool
	dataSize     uint32
	testDuration time.Duration
	useBytes     bool

	speedtestAddr = fmt.Sprintf("%s:%d", outbounds.SpeedtestDest, 0)
)

// speedtestCmd represents the speedtest command
var speedtestCmd = &cobra.Command{
	Use:   "speedtest",
	Short: "Speed test mode",
	Long:  "Perform a speed test through the proxy server. The server must have speed test support enabled.",
	Run:   runSpeedtestCmd,
}

func init() {
	initSpeedtestFlags()
	rootCmd.AddCommand(speedtestCmd)
}

func initSpeedtestFlags() {
	speedtestCmd.Flags().BoolVar(&skipDownload, "skip-download", false, "Skip download test")
	speedtestCmd.Flags().BoolVar(&skipUpload, "skip-upload", false, "Skip upload test")
	speedtestCmd.Flags().DurationVar(&testDuration, "duration", 10*time.Second, "Duration for each direction in time-based mode")
	speedtestCmd.Flags().Uint32Var(&dataSize, "data-size", 0, "Data size in bytes (switches to size-based mode when set)")
	speedtestCmd.Flags().BoolVar(&useBytes, "use-bytes", false, "Use bytes per second instead of bits per second")
}

func runSpeedtestCmd(cmd *cobra.Command, args []string) {
	logger.Info("speed test mode")
	sizeBased := cmd.Flags().Changed("data-size")
	runSpeedtest(defaultViper, sizeBased)
}

func runSpeedtest(v *viper.Viper, sizeBased bool) {
	if msg, err := runSpeedtestE(v, sizeBased); err != nil {
		logger.Fatal(msg, zap.Error(err))
	}
}

func runSpeedtestE(v *viper.Viper, sizeBased bool) (string, error) {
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

	type testResult struct {
		msg string
		err error
	}
	runChan := make(chan testResult, 1)
	go func() {
		if !skipDownload {
			if msg, err := runSingleTest(c, sizeBased, true); err != nil {
				runChan <- testResult{msg: msg, err: err}
				return
			}
		}
		if !skipUpload {
			if msg, err := runSingleTest(c, sizeBased, false); err != nil {
				runChan <- testResult{msg: msg, err: err}
				return
			}
		}
		runChan <- testResult{}
	}()

	select {
	case <-ctx.Done():
		logger.Info("received signal, shutting down gracefully")
	case res := <-runChan:
		if res.err != nil {
			return res.msg, res.err
		}
		logger.Info("speed test complete")
	}
	return "", nil
}

func runSingleTest(c client.Client, sizeBased, download bool) (string, error) {
	name := "upload"
	if download {
		name = "download"
	}
	logger.Info("performing " + name + " test")
	conn, err := c.TCP(speedtestAddr)
	if err != nil {
		if errors.As(err, &hyErrors.DialError{}) {
			return "failed to connect (server may not support speed test)", err
		}
		return "failed to connect", err
	}
	defer conn.Close()

	sc := &speedtest.Client{Conn: conn}
	var currentTotal uint64
	var elapsed time.Duration
	dur := testDuration
	if sizeBased {
		dur = 0
	}
	cb := func(d time.Duration, b uint64, done bool) {
		if !done {
			currentTotal += b
			elapsed += d
			var progress float64
			if sizeBased {
				progress = float64(currentTotal) / float64(dataSize) * 100
			} else {
				progress = float64(elapsed) / float64(testDuration) * 100
			}
			logger.Info(name+"ing",
				zap.Uint64("bytes", b),
				zap.String("progress", fmt.Sprintf("%.2f%%", progress)),
				zap.String("speed", formatSpeed(b, d, useBytes)))
		} else {
			logger.Info(name+" complete",
				zap.Uint64("bytes", b),
				zap.String("speed", formatSpeed(b, d, useBytes)))
		}
	}
	if download {
		err = sc.Download(dataSize, dur, cb)
	} else {
		err = sc.Upload(dataSize, dur, cb)
	}
	if err != nil {
		return name + " test failed", err
	}
	logger.Info(name + " test complete")
	return "", nil
}

func formatSpeed(bytes uint64, duration time.Duration, useBytes bool) string {
	speed := float64(bytes) / duration.Seconds()
	var units []string
	if useBytes {
		units = []string{"B/s", "KB/s", "MB/s", "GB/s"}
	} else {
		units = []string{"bps", "Kbps", "Mbps", "Gbps"}
		speed *= 8
	}
	unitIndex := 0
	for speed > 1000 && unitIndex < len(units)-1 {
		speed /= 1000
		unitIndex++
	}
	return fmt.Sprintf("%.2f %s", speed, units[unitIndex])
}
